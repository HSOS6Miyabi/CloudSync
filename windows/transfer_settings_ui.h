// Included in App. Preserve each workspace's choices across reconnects.
// The worker supplies method codes. No provider name determines the UI.
    ComboBox parallelFilesBox{nullptr},fileThreadsBox{nullptr};
    Expander parallelSettings{nullptr};
    TextBlock parallelSummary{nullptr};
    TextBlock transferSupportText{nullptr};
    struct TransferSupport{
        bool known=false,files=false;
        std::wstring upload,download;
    } transferSupport;

    ComboBox thresholdBox{nullptr},threadGrowthBox{nullptr};
    TextBlock threadExample{nullptr};
    static unsigned curve_value(ComboBox const& box,unsigned fallback){
        if(box&&box.SelectedIndex()>=0){
            auto selected=unbox_value_or<hstring>(box.SelectedItem(),hstring{});
            try{return static_cast<unsigned>(std::stoul(std::wstring(selected)));}catch(...){}
        }
        return fallback;
    }
    bool can_parallelize_file()const{
        auto supported=[](std::wstring const& method){
            return method==L"chunks"||method==L"multipart"||method==L"new-parts"||
                   method==L"verified-ranges"||method==L"conditional-ranges";
        };
        return !transferSupport.known||supported(transferSupport.upload)||supported(transferSupport.download);
    }
    void render_thread_example(){
        if(parallelSummary&&parallelFilesBox&&fileThreadsBox){
            auto files=std::to_wstring(transfer_limit(parallelFilesBox,8));
            auto parts=std::to_wstring(transfer_limit(fileThreadsBox,16));
            auto summary=ui::chinese()?L"最多同时传输 "+files+L" 个文件，每个文件最多 "+parts+L" 个并行请求":
                L"Up to "+files+L" simultaneous files · "+parts+L" requests per file";
            parallelSummary.Text(hstring(summary));
            Automation::AutomationProperties::SetName(parallelSettings,hstring(
                (ui::chinese()?L"传输并行度，":L"Parallel transfers, ")+summary));
        }
        if(!threadExample)return;
        const auto threshold=curve_value(thresholdBox,32);
        auto growth=std::max(2u,curve_value(threadGrowthBox,4));
        const bool supported=can_parallelize_file();
        auto limit=supported?transfer_limit(fileThreadsBox,16):1u;
        if(thresholdBox)thresholdBox.IsEnabled(limit>1);
        if(threadGrowthBox)threadGrowthBox.IsEnabled(limit>1);
        if(!supported){
            threadExample.Text(ui::chinese()?L"当前连接不支持按大小调整线程数。":L"Size-based threading is unavailable for this connection.");
            return;
        }
        auto count=[=](unsigned mib){
            unsigned n=1;
            for(auto ratio=mib/std::max(1u,threshold);ratio&&n<limit;ratio/=growth)++n;
            return std::to_wstring(n);
        };
        std::wstring label=ui::chinese()?L"预计单文件并发数（实际取决于传输方式）":L"Estimated parallel requests where supported";
        for(auto mib:{1u,100u,1000u,10000u}){
            label+=(mib==1||mib==1000)?L"\n":L"    ·    ";
            label+=std::to_wstring(mib)+L" MiB → "+count(mib);
        }
        threadExample.Text(hstring(label));
    }
    static unsigned transfer_limit(ComboBox const& box,unsigned limit){
        int index=box?box.SelectedIndex():-1;
        return index<0||static_cast<unsigned>(index)>=limit?limit/2:static_cast<unsigned>(index+1);
    }
    static std::wstring transfer_method(std::wstring const& method,bool zh){
        if(method==L"chunks")return zh?L"可同时传输多个数据块":L"Independent chunks";
        if(method==L"multipart")return zh?L"大文件可并行传输分片":L"Parallel parts for large files";
        if(method==L"new-parts")return zh?L"新建大文件可并行上传分片，覆盖已有版本需顺序上传":L"Parallel parts for new large files. Replacements upload in order.";
        if(method==L"part-contention")return zh?L"服务端拒绝同时上传多个分片，已临时改为逐片上传。其他文件仍可并行。":L"The service rejected concurrent parts. Uploading parts in order for now. Other files can still transfer in parallel.";
        if(method==L"verified-ranges")return zh?L"可并行读取同一版本的不同区段":L"Parallel ranges of a verified version";
        if(method==L"conditional-ranges")return zh?L"服务端支持范围读取并能核对版本时可并行":L"Parallel when the server can verify ranges and the version";
        if(method==L"ordered-session")return zh?L"此服务要求分片按顺序上传":L"The service requires ordered upload fragments.";
        if(method==L"stream")return zh?L"连续压缩或加密的数据需按顺序读取":L"Compressed or encrypted streams require ordered reads.";
        if(method==L"archive")return zh?L"并行度由备份引擎管理":L"Managed by the backup engine";
        if(method==L"read-only")return zh?L"当前工作区只读":L"This workspace is read-only.";
        if(method==L"exclusive-session")return zh?L"此连接使用独占会话，需顺序传输":L"This connection uses one exclusive session and transfers in order.";
        if(method==L"whole-object")return zh?L"此连接只支持整文件传输":L"This connection transfers whole files.";
        if(method==L"object-copy")return zh?L"本地文件复制由系统管理":L"Local copies are managed by Windows.";
        return zh?L"当前连接未提供分片能力，使用单线程":L"Using one thread because this connection does not advertise part support.";
    }
    void render_transfer_support(){
        if(!transferSupportText)return;
        bool zh=ui::chinese();
        std::wstring text;
        if(!transferSupport.known){
            text=zh?L"连接后会显示上传和下载支持的并行方式。":L"Connect to see how uploads and downloads can run in parallel.";
        }else{
            if(!transferSupport.files&&transferSupport.upload!=L"archive")text=zh?L"此工作区按顺序处理文件。\n":L"This workspace processes files in order.\n";
            text+=(zh?L"上传　":L"Upload   ")+transfer_method(transferSupport.upload,zh);
            text+=L"\n";
            text+=(zh?L"下载　":L"Download   ")+transfer_method(transferSupport.download,zh);
        }
        if(parallelFilesBox)parallelFilesBox.IsEnabled(!transferSupport.known||transferSupport.files);
        if(fileThreadsBox)fileThreadsBox.IsEnabled(can_parallelize_file());
        render_thread_example();
        transferSupportText.Text(hstring(text));
    }
    UIElement build_transfer_settings(){
        const bool zh=ui::chinese();
        StackPanel content;
        content.Spacing(12);
        StackPanel section;
        section.Spacing(8);
        build_pressure_controls(section);
        parallelSettings=Expander();
        parallelSettings.HorizontalAlignment(HorizontalAlignment::Stretch);
        parallelSettings.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        parallelSettings.IsExpanded(false);
        Automation::AutomationProperties::SetAutomationId(parallelSettings,L"ParallelTransferSettings");
        StackPanel heading;
        heading.Spacing(3);heading.Padding({0,6,0,6});
        heading.Children().Append(raw_text(zh?L"传输并行度":L"Parallel transfers",14));
        parallelSummary=raw_subdued(L"",12);
        parallelSummary.TextWrapping(TextWrapping::Wrap);parallelSummary.LineHeight(19);
        Automation::AutomationProperties::SetAutomationId(parallelSummary,L"ParallelTransferSummary");
        heading.Children().Append(parallelSummary);
        parallelSettings.Header(heading);
        auto row=[&](ComboBox& box,wchar_t const* id,wchar_t const* label,unsigned fallback,std::initializer_list<unsigned> values){
            Grid line;line.ColumnSpacing(16);
            ColumnDefinition name,number;
            name.Width({1,GridUnitType::Star});number.Width({0,GridUnitType::Auto});
            line.ColumnDefinitions().Append(name);line.ColumnDefinitions().Append(number);
            auto title=raw_text(hstring(label),14);
            title.TextWrapping(TextWrapping::Wrap);
            title.VerticalAlignment(VerticalAlignment::Center);
            line.Children().Append(title);
            box=ComboBox();box.Width(92);box.HorizontalAlignment(HorizontalAlignment::Right);
            Automation::AutomationProperties::SetAutomationId(box,id);
            Automation::AutomationProperties::SetName(box,label);
            auto saved=load_setting(id,L"");
            if(saved.empty()&&!wcscmp(id,L"ThreadsPerFile")){
                try{saved=std::to_wstring(std::clamp(std::stoi(load_setting(L"Parallelism",L"8")),1,16));}
                catch(...){saved=L"8";}
            }
            if(saved.empty())saved=std::to_wstring(fallback);
            int index=-1,defaultIndex=0,pos=0;
            for(unsigned n:values){
                auto value=std::to_wstring(n);
                box.Items().Append(box_value(hstring(value)));
                if(n==fallback)defaultIndex=pos;
                if(value==saved)index=pos;
                ++pos;
            }
            box.SelectedIndex(index<0?defaultIndex:index);
            Grid::SetColumn(box,1);line.Children().Append(box);
            content.Children().Append(line);
        };
        row(parallelFilesBox,L"ParallelFiles",zh?L"同时传输的文件数上限":L"Maximum simultaneous files",4,{1,2,3,4,5,6,7,8});
        row(fileThreadsBox,L"ThreadsPerFile",zh?L"每个文件的并行请求上限":L"Maximum parallel requests per file",8,{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16});
        row(thresholdBox,L"ThreadThresholdMiB",zh?L"开始并行传输的文件大小（MiB）":L"Start parallel transfers at (MiB)",32,{1,2,4,8,16,32,64,128,256,512,1024,2048,4096});
        row(threadGrowthBox,L"ThreadGrowth",zh?L"每增加一个并行请求所需的文件大小倍数":L"Size multiplier for each extra request",4,{2,3,4,5,6,8,10,12,16});
        threadExample=raw_subdued(L"",13);threadExample.TextWrapping(TextWrapping::Wrap);threadExample.LineHeight(21);
        Automation::AutomationProperties::SetAutomationId(threadExample,L"TransferEstimate");
        content.Children().Append(threadExample);
        for(auto const& box:{parallelFilesBox,fileThreadsBox,thresholdBox,threadGrowthBox}){
            box.SelectionChanged([weak=get_weak()](auto&&,auto&&){if(auto self=weak.get())self->render_thread_example();});
        }
        render_thread_example();
        transferSupportText=raw_subdued(L"",13);
        transferSupportText.TextWrapping(TextWrapping::Wrap);transferSupportText.LineHeight(21);
        Automation::AutomationProperties::SetAutomationId(transferSupportText,L"TransferSupport");
        content.Children().Append(transferSupportText);
        render_transfer_support();
        auto hint=raw_subdued(zh?L"设为 1 可关闭对应的并行传输。保存并重新连接后生效。":
            L"Set either limit to 1 to turn off that type of parallelism. Save and reconnect to apply.",12);
        hint.TextWrapping(TextWrapping::Wrap);
        content.Children().Append(hint);
        parallelSettings.Content(content);
        section.Children().Append(parallelSettings);
        return section;
    }
