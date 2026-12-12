using System.Globalization;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Renci.SshNet;
using Fagomson.RdpOverSsh.Services;
using VtNetCore.VirtualTerminal;
using VtNetCore.XTermParser;

namespace Fagomson.RdpOverSsh;

public partial class TerminalWindow : Window
{
    private const int TerminalHistoryLines=10000;
    private readonly ShellStream _shell;
    private readonly VirtualTerminalController _terminal=new VirtualTerminalController();
    private readonly DataConsumer _consumer;
    private readonly DispatcherTimer _timer;
    private readonly DispatcherTimer _selectionScrollTimer;
    private readonly Typeface _typeface=new Typeface("Consolas");
    private double _cellWidth=8.4;
    private double _cellHeight=17;
    private int _columns=100;
    private int _rows=30;
    private int _lastChange=-1;
    private static readonly byte[] BracketedPasteEnableMarker=Encoding.ASCII.GetBytes("[?2004h");
    private static readonly byte[] BracketedPasteDisableMarker=Encoding.ASCII.GetBytes("[?2004l");
    private static readonly byte[] BracketedPasteInputPrefix=Encoding.ASCII.GetBytes("\u001b[200~");
    private static readonly byte[] BracketedPasteInputSuffix=Encoding.ASCII.GetBytes("\u001b[201~");
    private readonly ConcurrentQueue<byte[]> _pendingOutput=new ConcurrentQueue<byte[]>();
    private readonly List<byte> _terminalInputCarry=new List<byte>();
    private readonly CancellationTokenSource _readerCts=new CancellationTokenSource();
    private bool _clearingKeyboardInput;
    private bool _bracketedPasteMode;
    private Exception? _lastInputError;
    private volatile Exception? _readerError;
    private volatile bool _shellEnded;
    private bool _channelClosedNotified;
    public bool IsChannelClosed => _shellEnded||_channelClosedNotified;
    public Func<Task>? ReopenAsync { get; set; }
    internal event Action<byte[]>? OutputReceivedForDiagnostics;
    private bool _cursorVisible=true;
    private DateTime _nextCursorBlink=DateTime.UtcNow.AddMilliseconds(500);
    private (int Row,int Column)? _selectionAnchor;
    private (int Row,int Column)? _selectionEnd;
    private bool _selectionInProgress;
    private bool _selectionHasRange;
    private bool _updatingScrollBar;
    private int _selectionScrollDirection;
    private Point _selectionPointer;
    private static readonly Brush SelectionBrush=new SolidColorBrush(Color.FromArgb(105,42,126,190));

    public TerminalWindow(ShellStream shell,string host) : this(shell, host, () => "any") { }

    internal TerminalWindow(ShellStream shell, string host, Func<string> currentPlatform)
    {
        InitializeComponent();KeyboardInput.ContextMenu=TerminalHost.ContextMenu;if(LocalizationService.IsEnglish){CopySelectionMenuItem.Header="Copy selection";PasteMenuItem.Header="Paste";SelectAllMenuItem.Header="Select visible screen";}DataObject.AddPastingHandler(KeyboardInput,KeyboardInput_Pasting);_shell=shell;Title="SSH — "+host+TerminalTraceTitle;_consumer=new DataConsumer(_terminal);_terminal.MaximumHistoryLines=TerminalHistoryLines;_terminal.ResizeView(_columns,_rows);InstallTerminalTrace(host);_terminal.SendData+=delegate(object? sender,SendDataEventArgs e){WriteTerminalBytes(e.Data,"terminal-response");};_terminal.WindowTitleChanged+=delegate(object? sender,TextEventArgs e){Dispatcher.BeginInvoke(new Action(()=>{if(!_channelClosedNotified)Title="SSH — "+host+" — "+FixRemoteTitle(e.Text)+TerminalTraceTitle;}));};
        CommandBar.CurrentPlatform = currentPlatform;
        CommandBar.BindChannelInput(TransferCommand, SendTerminalEnter);
        MeasureCell();_timer=new DispatcherTimer(DispatcherPriority.Background){Interval=TimeSpan.FromMilliseconds(16)};_timer.Tick+=ReadAndRender;_timer.Start();_selectionScrollTimer=new DispatcherTimer(DispatcherPriority.Input){Interval=TimeSpan.FromMilliseconds(55)};_selectionScrollTimer.Tick+=SelectionScrollTick;_ = Task.Run(ReadShellLoop);Closed+=delegate{_shellEnded=true;CloseTerminalTrace();_timer.Stop();_selectionScrollTimer.Stop();_readerCts.Cancel();_shell.Dispose();};Loaded+=delegate{QueueKeyboardFocus();};
    }

    private void MeasureCell()
    {
        var text=new FormattedText("M",CultureInfo.InvariantCulture,FlowDirection.LeftToRight,_typeface,14,Brushes.White,1.0);_cellWidth=Math.Max(7,text.WidthIncludingTrailingWhitespace);_cellHeight=Math.Max(16,text.Height);
    }

    private void ReadAndRender(object? sender,EventArgs e)
    {
        try
        {
            var received=false;
            var processed=0;
            var previousTop=_terminal.ViewPort.TopRow;
            var followOutput=IsAtBottom()&&!_selectionInProgress;
            var budget=System.Diagnostics.Stopwatch.StartNew();
            while(processed<65536&&budget.ElapsedMilliseconds<7&&_pendingOutput.TryDequeue(out var chunk))
            {
                processed+=chunk.Length;received=true;
                TraceTerminalReceive(chunk);
                OutputReceivedForDiagnostics?.Invoke(chunk);
                PushTerminalOutput(chunk);
            }
            if(received)
            {
                TraceTerminalState("follow.before","follow_output",followOutput,"previous_top",previousTop,
                    "target_top",followOutput?MaximumTopRow():ClampTopRow(previousTop));
                _terminal.ViewPort.TopRow=followOutput?MaximumTopRow():ClampTopRow(previousTop);
                TraceTerminalState("follow.after");
            }
            var blink=false;
            if(DateTime.UtcNow>=_nextCursorBlink)
            {
                _cursorVisible=!_cursorVisible;
                _nextCursorBlink=DateTime.UtcNow.AddMilliseconds(500);
                blink=true;
            }
            if(received||blink||_lastChange!=_terminal.ChangeCount)
            {
                _lastChange=_terminal.ChangeCount;
                Render();
            }
            // Drain the final output before showing EOF; keep it available for copying.
            if(_shellEnded&&_pendingOutput.IsEmpty)
            {
                if(_readerError!=null)TraceTerminalFailure("channel-end",_readerError);
                CompleteTerminalChannel(_readerError==null?"remote-eof":"channel-error");
            }
        }
        catch(Exception ex)
        {
            TraceTerminalFailure("read-render",ex);
            _readerError=ex;
            CompleteTerminalChannel("render-error",false);
        }
    }

    private void ReadShellLoop()
    {
        try
        {
            var buffer=new byte[8192];
            while(!_readerCts.IsCancellationRequested)
            {
                var read=_shell.Read(buffer,0,buffer.Length);
                if(read<=0)return;
                var chunk=new byte[read];
                Buffer.BlockCopy(buffer,0,chunk,0,read);
                _pendingOutput.Enqueue(chunk);
            }
        }
        catch(ObjectDisposedException) when(_readerCts.IsCancellationRequested){}
        catch(Exception ex){if(!_readerCts.IsCancellationRequested)_readerError=ex;}
        finally{if(!_readerCts.IsCancellationRequested)_shellEnded=true;}
    }

    private void CompleteTerminalChannel(string reason,bool render=true)
    {
        if(_channelClosedNotified)return;
        _channelClosedNotified=true;
        _shellEnded=true;
        _timer.Stop();
        _cursorVisible=false;
        KeyboardInput.IsReadOnly=true;
        PasteMenuItem.IsEnabled=false;
        CommandBar.CloseChannel();
        _selectionScrollTimer.Stop();_selectionInProgress=false;
        if(TerminalHost.IsMouseCaptured)TerminalHost.ReleaseMouseCapture();
        ChannelStatusText.Text=LocalizationService.IsEnglish?"SSH terminal closed. Output is preserved; input is disabled.":"SSH-терминал завершён. Вывод сохранён; ввод недоступен.";
        ChannelStatusBanner.Visibility=Visibility.Visible;
        ReopenTerminalButton.IsEnabled=ReopenAsync!=null;
        Title+=LocalizationService.IsEnglish
            ?" | session ended; reopen the terminal"
            :" | сеанс завершён; откройте терминал заново";
        TraceTerminalState("channel.closed","reason",reason,
            "error_type",_readerError?.GetType().FullName);
        if(render)Render();
    }

    public void NotifyConnectionLost()
    {
        if(_channelClosedNotified)return;
        _shellEnded=true;
        _readerCts.Cancel();
        try{_shell.Dispose();}catch{}
    }

    private async void ReopenTerminal_Click(object sender,RoutedEventArgs e)
    {
        if(ReopenAsync==null)return;
        ReopenTerminalButton.IsEnabled=false;
        try{await ReopenAsync();}
        catch(Exception ex){MessageBox.Show(this,ex.Message,"SSH",MessageBoxButton.OK,MessageBoxImage.Warning);}
        finally{ReopenTerminalButton.IsEnabled=true;}
    }

    private void CloseTerminal_Click(object sender,RoutedEventArgs e)=>Close();

    private void PushTerminalOutput(byte[] chunk)
    {
        if(chunk.Length==0)return;
        _terminalInputCarry.AddRange(chunk);
        var pending=_terminalInputCarry.ToArray();
        var safeLength=FindCompleteTerminalPrefixLength(pending);
        safeLength=Math.Min(safeLength,FindTrailingMarkerPrefixStart(pending,BracketedPasteEnableMarker));
        safeLength=Math.Min(safeLength,FindTrailingMarkerPrefixStart(pending,BracketedPasteDisableMarker));
        TraceTerminalState("buffer","received_bytes",chunk.Length,"complete_bytes",safeLength,"buffer_bytes",pending.Length);if(safeLength<=0)return;
        var complete=new byte[safeLength];
        Buffer.BlockCopy(pending,0,complete,0,safeLength);
        _terminalInputCarry.RemoveRange(0,safeLength);
        var terminalData=ConsumeBracketedPasteModeSequences(complete);
        PushTerminalData(terminalData);
    }

    private void PushTerminalData(byte[] data)
    {
        var segmentStart=0;
        for(var index=0;index<data.Length;index++)
        {
            if(data[index]!=0x1b||index+1>=data.Length||data[index+1]!=(byte)']')continue;
            var sequenceEnd=FindTerminalStringEnd(data,index+2,true);
            if(sequenceEnd<0)break;
            PushTerminalSlice(data,segmentStart,index-segmentStart);
            PushTerminalSlice(data,index,sequenceEnd-index+1);
            index=sequenceEnd;
            segmentStart=sequenceEnd+1;
        }
        PushTerminalSlice(data,segmentStart,data.Length-segmentStart);
    }

    private void PushTerminalSlice(byte[] data,int start,int length)
    {
        if(length<=0)return;
        var slice=new byte[length];
        Buffer.BlockCopy(data,start,slice,0,length);
        PushTerminalSliceWithTrace(slice);
    }

    private static int FindCompleteTerminalPrefixLength(byte[] data)
    {
        for(var index=0;index<data.Length;index++)
        {
            if(data[index]!=0x1b)continue;
            if(index+1>=data.Length)return index;
            var introducer=data[index+1];
            if(introducer==(byte)'[')
            {
                var sequenceEnd=index+2;
                for(;sequenceEnd<data.Length;sequenceEnd++)
                {
                    var value=data[sequenceEnd];
                    if(value>=0x40&&value<=0x7e){index=sequenceEnd;break;}
                    if(value<0x20||value>0x3f){index=sequenceEnd;break;}
                }
                if(sequenceEnd>=data.Length)return index;
                continue;
            }
            if(introducer==(byte)']'||introducer==(byte)'P'||introducer==(byte)'X'||introducer==(byte)'^'||introducer==(byte)'_')
            {
                var sequenceEnd=FindTerminalStringEnd(data,index+2,introducer==(byte)']');
                if(sequenceEnd<0)return index;
                index=sequenceEnd;continue;
            }
            index++;
        }
        return data.Length;
    }

    private static int FindTerminalStringEnd(byte[] data,int start,bool allowBell)
    {
        for(var index=start;index<data.Length;index++)
        {
            if(allowBell&&data[index]==0x07)return index;
            if(data[index]!=0x1b)continue;
            if(index+1>=data.Length)return -1;
            if(data[index+1]==(byte)'\\')return index+1;
        }
        return -1;
    }

    private static int FindTrailingMarkerPrefixStart(byte[] data,byte[] marker)
    {
        var maximum=Math.Min(data.Length,marker.Length-1);
        for(var length=maximum;length>0;length--)
        {
            var start=data.Length-length;
            var matches=true;
            for(var offset=0;offset<length;offset++)
            {
                if(data[start+offset]==marker[offset])continue;
                matches=false;break;
            }
            if(matches)return start;
        }
        return data.Length;
    }

    private byte[] ConsumeBracketedPasteModeSequences(byte[] data)
    {
        var output=new List<byte>(data.Length);
        for(var index=0;index<data.Length;index++)
        {
            if(data[index]==0x1b&&MatchesMarker(data,index+1,BracketedPasteEnableMarker))
            {
                _bracketedPasteMode=true;_terminal.SetBracketedPasteMode(true);index+=BracketedPasteEnableMarker.Length;continue;
            }
            if(data[index]==0x1b&&MatchesMarker(data,index+1,BracketedPasteDisableMarker))
            {
                _bracketedPasteMode=false;_terminal.SetBracketedPasteMode(false);index+=BracketedPasteDisableMarker.Length;continue;
            }
            var recoveryBoundary=index==0||data[index-1]=='\r'||data[index-1]=='\n';
            if(recoveryBoundary&&MatchesMarker(data,index,BracketedPasteEnableMarker))
            {
                _bracketedPasteMode=true;_terminal.SetBracketedPasteMode(true);index+=BracketedPasteEnableMarker.Length-1;continue;
            }
            if(recoveryBoundary&&MatchesMarker(data,index,BracketedPasteDisableMarker))
            {
                _bracketedPasteMode=false;_terminal.SetBracketedPasteMode(false);index+=BracketedPasteDisableMarker.Length-1;continue;
            }
            output.Add(data[index]);
        }
        return output.ToArray();
    }

    private static bool MatchesMarker(byte[] data,int start,byte[] marker)
    {
        if(start<0||start+marker.Length>data.Length)return false;
        for(var offset=0;offset<marker.Length;offset++)if(data[start+offset]!=marker[offset])return false;
        return true;
    }

    private void Render()
    {
        var top=ClampTopRow(_terminal.ViewPort.TopRow);if(top!=_terminal.ViewPort.TopRow)_terminal.ViewPort.TopRow=top;
        var width=Math.Max(1,TerminalHost.ActualWidth);var height=Math.Max(1,TerminalHost.ActualHeight);var drawing=new DrawingGroup();
        var diagnosticLayout=TerminalTraceEnabled?new StringBuilder():null;var diagnosticRow=0;
        using(var context=drawing.Open())
        {
            context.DrawRectangle(Brushes.Black,null,new Rect(0,0,width,height));var rows=_terminal.ViewPort.GetPageSpans(_terminal.ViewPort.TopRow,_rows,_columns);var y=0d;
            foreach(var row in rows)
            {
                var x=0d;var diagnosticSpans=0;var diagnosticInk=0;
                foreach(var span in row.Spans)
                {
                    var value=span.Hidden?new string(' ',span.Text.Length):span.Text;if(diagnosticLayout!=null){diagnosticSpans++;foreach(var character in value)if(!char.IsWhiteSpace(character))diagnosticInk++;}var spanWidth=value.Length*_cellWidth;var foreground=Brush(span.ForgroundColor,Brushes.White);var background=Brush(span.BackgroundColor,Brushes.Black);
                    if(background!=Brushes.Black)context.DrawRectangle(background,null,new Rect(x,y,spanWidth,_cellHeight));
                    if(value.Length>0)
                    {
                        var typeface=new Typeface(new FontFamily("Consolas"),span.Italic?FontStyles.Italic:FontStyles.Normal,span.Bold?FontWeights.Bold:FontWeights.Normal,FontStretches.Normal);var formatted=new FormattedText(value,CultureInfo.InvariantCulture,FlowDirection.LeftToRight,typeface,14,foreground,1.0);context.DrawText(formatted,new Point(x,y));
                        if(span.Underline)context.DrawLine(new Pen(foreground,1),new Point(x,y+_cellHeight-2),new Point(x+spanWidth,y+_cellHeight-2));
                    }
                    x+=spanWidth;
                }
                if(diagnosticLayout!=null&&diagnosticRow<128)diagnosticLayout.Append(diagnosticRow).Append(':').Append(diagnosticSpans).Append('/').Append(diagnosticInk).Append(';');diagnosticRow++;
                y+=_cellHeight;
            }
            DrawSelection(context);var cursor=_terminal.ViewPort.CursorPosition;if(_cursorVisible&&IsAtBottom()&&cursor.Row>=0&&cursor.Row<_rows){var cursorX=cursor.Column*_cellWidth;var cursorY=(cursor.Row+1)*_cellHeight-2;context.DrawLine(new Pen(Brushes.White,2),new Point(cursorX+1,cursorY),new Point(cursorX+_cellWidth-1,cursorY));}
        }
        drawing.Freeze();var image=new DrawingImage(drawing);image.Freeze();TerminalImage.Width=width;TerminalImage.Height=height;TerminalImage.Source=image;UpdateScrollBar();TraceTerminalRender(diagnosticLayout?.ToString()??"",width,height);
    }

    private void DrawSelection(DrawingContext context)
    {
        if(!TryGetSelection(out var startRow,out var startColumn,out var endRow,out var endColumn))return;
        var viewTop=_terminal.ViewPort.TopRow;var firstVisible=Math.Max(startRow,viewTop);var lastVisible=Math.Min(endRow,viewTop+_rows-1);
        for(var row=firstVisible;row<=lastVisible;row++)
        {
            var first=row==startRow?startColumn:0;var last=row==endRow?endColumn:_columns-1;
            if(last<first)continue;
            context.DrawRectangle(SelectionBrush,null,new Rect(first*_cellWidth,(row-viewTop)*_cellHeight,(last-first+1)*_cellWidth,_cellHeight));
        }
    }

    private bool TryGetSelection(out int startRow,out int startColumn,out int endRow,out int endColumn)
    {
        startRow=startColumn=endRow=endColumn=0;
        if(!_selectionHasRange||!_selectionAnchor.HasValue||!_selectionEnd.HasValue)return false;
        var first=_selectionAnchor.Value;var last=_selectionEnd.Value;
        var firstIndex=(long)first.Row*_columns+first.Column;var lastIndex=(long)last.Row*_columns+last.Column;
        if(firstIndex>lastIndex){var swap=first;first=last;last=swap;}
        startRow=first.Row;startColumn=first.Column;endRow=last.Row;endColumn=last.Column;return true;
    }

    private List<string> ReadVisibleRows()
    {
        var result=new List<string>();var rows=_terminal.ViewPort.GetPageSpans(_terminal.ViewPort.TopRow,_rows,_columns);
        foreach(var row in rows)
        {
            var text=new StringBuilder();foreach(var span in row.Spans)text.Append(span.Hidden?new string(' ',span.Text.Length):span.Text);
            if(text.Length<_columns)text.Append(' ',_columns-text.Length);else if(text.Length>_columns)text.Length=_columns;
            result.Add(text.ToString());
        }
        while(result.Count<_rows)result.Add(new string(' ',_columns));
        return result;
    }

    private void CopySelectionToClipboard()
    {
        if(!TryGetSelection(out var startRow,out var startColumn,out var endRow,out var endColumn))return;
        var range=new TextRange{Start=new TextPosition(startColumn,startRow),End=new TextPosition(endColumn,endRow)};var value=_terminal.GetText(range).TrimEnd('\r','\n');if(value.Length==0)return;
        for(var attempt=0;attempt<3;attempt++)
        {
            try{Clipboard.SetText(value);return;}catch when(attempt<2){Thread.Sleep(25);}
            catch{MessageBox.Show(this,LocalizationService.IsEnglish?"Windows clipboard is temporarily unavailable. Try copying again.":"Буфер обмена Windows временно недоступен. Повторите копирование.",LocalizationService.IsEnglish?"Copy":"Копирование",MessageBoxButton.OK,MessageBoxImage.Information);return;}
        }
    }

    private (int Row,int Column) MouseCell(MouseEventArgs e){return MouseCell(e.GetPosition(TerminalHost));}
    private (int Row,int Column) MouseCell(Point point)
    {
        var visibleRow=Math.Max(0,Math.Min(_rows-1,(int)Math.Floor(Math.Max(0,Math.Min(Math.Max(0,TerminalHost.ActualHeight-1),point.Y))/_cellHeight)));var row=Math.Max(0,Math.Min(_terminal.BottomRow,_terminal.ViewPort.TopRow+visibleRow));var column=Math.Max(0,Math.Min(_columns-1,(int)Math.Floor(Math.Max(0,point.X)/_cellWidth)));return (row,column);
    }

    private void ClearSelection()
    {
        if(!_selectionAnchor.HasValue&&!_selectionEnd.HasValue)return;
        _selectionAnchor=null;_selectionEnd=null;_selectionHasRange=false;_selectionInProgress=false;Render();
    }

    private static Brush Brush(string value,Brush fallback){try{return (Brush)new BrushConverter().ConvertFromString(value)!;}catch{return fallback;}}
    private static string FixRemoteTitle(string value)
    {
        if(value.IndexOf('Ð')<0&&value.IndexOf('Ñ')<0)return value;
        try{return Encoding.UTF8.GetString(Encoding.GetEncoding(28591).GetBytes(value));}catch{return value;}
    }
    private void TerminalHost_SizeChanged(object sender,SizeChangedEventArgs e)
    {
        var columns=Math.Max(20,(int)(e.NewSize.Width/_cellWidth));var rows=Math.Max(8,(int)(e.NewSize.Height/_cellHeight));if(columns==_columns&&rows==_rows)return;TraceTerminalState("resize.before","new_columns",columns,"new_rows",rows,"pixel_width",e.NewSize.Width,"pixel_height",e.NewSize.Height);var previousTop=_terminal.ViewPort.TopRow;var followOutput=IsAtBottom();_selectionAnchor=null;_selectionEnd=null;_selectionHasRange=false;_selectionInProgress=false;_selectionScrollTimer.Stop();_columns=columns;_rows=rows;_terminal.ResizeView(columns,rows);_terminal.ViewPort.TopRow=followOutput?MaximumTopRow():ClampTopRow(previousTop);try{if(!_shellEnded){_shell.ChangeWindowSize((uint)columns,(uint)rows,(uint)Math.Max(1,e.NewSize.Width),(uint)Math.Max(1,e.NewSize.Height));TraceTerminalState("resize.sent");}}catch(Exception ex){TraceTerminalFailure("resize",ex);}Render();
    }
    private void Window_Activated(object sender,EventArgs e){QueueKeyboardFocus();}
    private void TerminalHost_Loaded(object sender,RoutedEventArgs e){QueueKeyboardFocus();}
    private void TerminalHost_IsVisibleChanged(object sender,DependencyPropertyChangedEventArgs e){if(TerminalHost.IsVisible)QueueKeyboardFocus();}
    private void TerminalHost_PreviewMouseDown(object sender,MouseButtonEventArgs e)
    {
        if(e.ChangedButton!=MouseButton.Left)return;
        FocusKeyboardInput();_selectionPointer=e.GetPosition(TerminalHost);var cell=MouseCell(_selectionPointer);_selectionAnchor=cell;_selectionEnd=cell;_selectionInProgress=true;_selectionHasRange=false;_selectionScrollDirection=0;_selectionScrollTimer.Stop();TerminalHost.CaptureMouse();Render();e.Handled=true;
    }
    private void TerminalHost_PreviewMouseMove(object sender,MouseEventArgs e)
    {
        if(!_selectionInProgress||e.LeftButton!=MouseButtonState.Pressed)return;
        _selectionPointer=e.GetPosition(TerminalHost);var cell=MouseCell(_selectionPointer);if(_selectionEnd!=cell){_selectionEnd=cell;_selectionHasRange=_selectionAnchor.HasValue&&_selectionAnchor.Value!=cell;Render();}UpdateSelectionAutoScroll();e.Handled=true;
    }
    private void TerminalHost_PreviewMouseUp(object sender,MouseButtonEventArgs e)
    {
        if(e.ChangedButton!=MouseButton.Left||!_selectionInProgress)return;
        _selectionPointer=e.GetPosition(TerminalHost);_selectionEnd=MouseCell(_selectionPointer);_selectionHasRange=_selectionAnchor.HasValue&&_selectionAnchor.Value!=_selectionEnd.Value;_selectionInProgress=false;_selectionScrollDirection=0;_selectionScrollTimer.Stop();TerminalHost.ReleaseMouseCapture();if(!_selectionHasRange){_selectionAnchor=null;_selectionEnd=null;}Render();QueueKeyboardFocus();e.Handled=true;
    }
    private void TerminalHost_LostMouseCapture(object sender,MouseEventArgs e){if(!_selectionInProgress)return;_selectionInProgress=false;_selectionScrollDirection=0;_selectionScrollTimer.Stop();Render();}
    private void TerminalHost_PreviewMouseWheel(object sender,MouseWheelEventArgs e){ScrollBy(e.Delta>0?-3:3);e.Handled=true;}
    private void TerminalContextMenu_Opened(object sender,RoutedEventArgs e){CopySelectionMenuItem.IsEnabled=_selectionHasRange;try{PasteMenuItem.IsEnabled=!_shellEnded&&Clipboard.ContainsText();}catch{PasteMenuItem.IsEnabled=false;}}
    private void CopySelection_Click(object sender,RoutedEventArgs e){CopySelectionToClipboard();QueueKeyboardFocus();}
    private void PasteClipboard_Click(object sender,RoutedEventArgs e){PasteClipboard();QueueKeyboardFocus();}
    private void SelectAllVisible_Click(object sender,RoutedEventArgs e){var top=_terminal.ViewPort.TopRow;_selectionAnchor=(top,0);_selectionEnd=(Math.Min(_terminal.BottomRow,top+_rows-1),_columns-1);_selectionHasRange=true;Render();QueueKeyboardFocus();}
    private void QueueKeyboardFocus()
    {
        Dispatcher.BeginInvoke(new Action(() => { if (!CommandBar.IsKeyboardFocusWithin) FocusKeyboardInput(); }), DispatcherPriority.Input);
    }
    private void FocusKeyboardInput(){if(_channelClosedNotified||System.Windows.Input.Mouse.Captured!=null)return;KeyboardInput.Focus();Keyboard.Focus(KeyboardInput);}
    private void KeyboardInput_TextChanged(object sender,TextChangedEventArgs e)
    {
        if(_clearingKeyboardInput||string.IsNullOrEmpty(KeyboardInput.Text))return;
        var value=KeyboardInput.Text;_clearingKeyboardInput=true;KeyboardInput.Clear();_clearingKeyboardInput=false;
        SendShellBytes(Encoding.UTF8.GetBytes(value));
    }
    private void KeyboardInput_Pasting(object sender,DataObjectPastingEventArgs e)
    {
        string? value=null;
        if(e.SourceDataObject.GetDataPresent(DataFormats.UnicodeText,true))value=e.SourceDataObject.GetData(DataFormats.UnicodeText,true) as string;
        else if(e.SourceDataObject.GetDataPresent(DataFormats.Text,true))value=e.SourceDataObject.GetData(DataFormats.Text,true) as string;
        if(value==null)return;
        e.CancelCommand();
        if(value.Length==0)return;
        PasteText(value);
    }
    private bool TransferCommand(string text)
    {
        if (IsChannelClosed) return false;
        PasteText(text);
        if (IsChannelClosed) return false;
        FocusKeyboardInput();
        return true;
    }

    private void SendTerminalEnter()
    {
        if (IsChannelClosed) return;
        SendShellBytes(new byte[] { 13 });
        if (!IsChannelClosed) FocusKeyboardInput();
    }

    private void PasteText(string value)
    {
        if(value.Length==0)return;var normalized=value.Replace("\r\n","\n").Replace("\r","\n");
        var content=Encoding.UTF8.GetBytes(_bracketedPasteMode?normalized:normalized.Replace("\n","\r"));
        if(!_bracketedPasteMode){SendShellBytes(content);return;}
        var payload=new byte[BracketedPasteInputPrefix.Length+content.Length+BracketedPasteInputSuffix.Length];
        Buffer.BlockCopy(BracketedPasteInputPrefix,0,payload,0,BracketedPasteInputPrefix.Length);
        Buffer.BlockCopy(content,0,payload,BracketedPasteInputPrefix.Length,content.Length);
        Buffer.BlockCopy(BracketedPasteInputSuffix,0,payload,BracketedPasteInputPrefix.Length+content.Length,BracketedPasteInputSuffix.Length);
        SendShellBytes(payload);
    }
    private void PasteClipboard(){try{if(Clipboard.ContainsText())PasteText(Clipboard.GetText());}catch{}}
    private void KeyboardInput_PreviewKeyDown(object sender,KeyEventArgs e)
    {
        if(TryHandleTerminalKey(e))return;
        if(e.Key==Key.Enter||e.Key==Key.Return){SendTerminalEnter();e.Handled=true;return;}
        if(e.Key==Key.Back){SendShellBytes(new byte[]{127});e.Handled=true;return;}
        if(e.Key==Key.Tab){SendShellBytes(new byte[]{9});e.Handled=true;return;}
    }

    private void SendShellBytes(byte[] data)
    {
        if(_shellEnded||_readerCts.IsCancellationRequested)return;
        ClearSelection();
        _cursorVisible=true;
        _nextCursorBlink=DateTime.UtcNow.AddMilliseconds(500);
        WriteTerminalBytes(data,"keyboard-or-paste");
    }

    private void WriteTerminalBytes(byte[] data,string origin)
    {
        if(_shellEnded||_readerCts.IsCancellationRequested)return;
        TraceTerminalTransmit(data,origin);
        try
        {
            _shell.Write(data,0,data.Length);
            _shell.Flush();
        }
        catch(Exception ex)
        {
            TraceTerminalFailure(origin=="terminal-response"?"response-write":"input-write",ex);
            _lastInputError=ex;
            _readerError=ex;
            _shellEnded=true;
        }
    }
    private void TerminalHost_PreviewKeyDown(object sender,KeyEventArgs e)
    {
        TryHandleTerminalKey(e);
    }

    private bool TryHandleTerminalKey(KeyEventArgs e)
    {
        TraceTerminalKey(e);var key=e.Key==Key.System?e.SystemKey:e.Key;
        if (CommandBar.FocusFromTerminal(key, Keyboard.Modifiers)) { e.Handled = true; return true; }
        if(key==Key.LeftCtrl||key==Key.RightCtrl||key==Key.LeftShift||key==Key.RightShift||key==Key.LeftAlt||key==Key.RightAlt||key==Key.LWin||key==Key.RWin)return false;
        var control=(Keyboard.Modifiers&ModifierKeys.Control)!=0;var shift=(Keyboard.Modifiers&ModifierKeys.Shift)!=0;if(control&&shift&&key==Key.C){CopySelectionToClipboard();e.Handled=true;return true;}if(control&&!shift&&key==Key.C&&_selectionHasRange){CopySelectionToClipboard();e.Handled=true;return true;}if(control&&shift&&key==Key.V){PasteClipboard();e.Handled=true;return true;}if(shift&&!control&&key==Key.PageUp){ScrollBy(-Math.Max(1,_rows-1));e.Handled=true;return true;}if(shift&&!control&&key==Key.PageDown){ScrollBy(Math.Max(1,_rows-1));e.Handled=true;return true;}if(control&&shift&&key==Key.Home){SetTopRow(0);e.Handled=true;return true;}if(control&&shift&&key==Key.End){SetTopRow(MaximumTopRow());e.Handled=true;return true;}if(control&&key==Key.C){SendShellBytes(new byte[]{3});e.Handled=true;return true;}if(control&&key==Key.V){PasteClipboard();e.Handled=true;return true;}
        if(_shellEnded){e.Handled=true;return true;}
        if(control || IsTerminalControlKey(key))
        {
            var handled=_terminal.KeyPressed(key.ToString(),control,shift);if(handled)e.Handled=true;return handled;
        }
        return false;
    }

    private int MaximumTopRow(){return Math.Max(0,_terminal.BottomRow-_rows+1);}
    private int ClampTopRow(int value){return Math.Max(0,Math.Min(MaximumTopRow(),value));}
    private bool IsAtBottom(){return _terminal.ViewPort.TopRow>=MaximumTopRow();}
    private void SetTopRow(int value,bool render=true)
    {
        var next=ClampTopRow(value);if(next==_terminal.ViewPort.TopRow){UpdateScrollBar();return;}_terminal.ViewPort.TopRow=next;if(render)Render();else UpdateScrollBar();
    }
    private void ScrollBy(int lines){SetTopRow(_terminal.ViewPort.TopRow+lines);}
    private void UpdateScrollBar()
    {
        if(!IsInitialized)return;var maximum=MaximumTopRow();var top=ClampTopRow(_terminal.ViewPort.TopRow);_updatingScrollBar=true;try{TerminalScrollBar.Minimum=0;TerminalScrollBar.Maximum=maximum;TerminalScrollBar.ViewportSize=Math.Max(1,_rows);TerminalScrollBar.SmallChange=1;TerminalScrollBar.LargeChange=Math.Max(1,_rows-1);TerminalScrollBar.Value=top;TerminalScrollBar.IsEnabled=maximum>0;}finally{_updatingScrollBar=false;}
    }
    private void TerminalScrollBar_ValueChanged(object sender,RoutedPropertyChangedEventArgs<double> e){if(!_updatingScrollBar)SetTopRow((int)Math.Round(e.NewValue));}
    private void UpdateSelectionAutoScroll()
    {
        if(_selectionPointer.Y<0)_selectionScrollDirection=-Math.Min(6,1+(int)(-_selectionPointer.Y/_cellHeight));else if(_selectionPointer.Y>TerminalHost.ActualHeight)_selectionScrollDirection=Math.Min(6,1+(int)((_selectionPointer.Y-TerminalHost.ActualHeight)/_cellHeight));else _selectionScrollDirection=0;if(_selectionScrollDirection==0)_selectionScrollTimer.Stop();else if(!_selectionScrollTimer.IsEnabled)_selectionScrollTimer.Start();
    }
    private void SelectionScrollTick(object? sender,EventArgs e)
    {
        if(!_selectionInProgress||_selectionScrollDirection==0){_selectionScrollTimer.Stop();return;}var previous=_terminal.ViewPort.TopRow;SetTopRow(previous+_selectionScrollDirection,false);if(previous==_terminal.ViewPort.TopRow){_selectionScrollTimer.Stop();return;}var boundary=new Point(_selectionPointer.X,_selectionScrollDirection<0?0:Math.Max(0,TerminalHost.ActualHeight-1));_selectionEnd=MouseCell(boundary);_selectionHasRange=_selectionAnchor.HasValue&&_selectionAnchor.Value!=_selectionEnd.Value;Render();
    }

    private static bool IsTerminalControlKey(Key key)
    {
        return key==Key.Escape||key==Key.Delete||key==Key.Insert||
               key==Key.Home||key==Key.End||key==Key.PageUp||key==Key.PageDown||key==Key.Left||key==Key.Right||
               key==Key.Up||key==Key.Down||key==Key.F1||key==Key.F2||key==Key.F3||key==Key.F4||key==Key.F5||
               key==Key.F6||key==Key.F7||key==Key.F8||key==Key.F9||key==Key.F10||key==Key.F11||key==Key.F12;
    }

}
