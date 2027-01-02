// Included inside App. Focused native WinUI theme resource smoke only.
// Uses the normal SmokeIsolation volatile registry and private TEMP directory;
// no sync agent, saved workspace, CF, provider, account, or external operation.
winrt::fire_and_forget smoke_theme_brushes_only(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    bool passed=false;
    unsigned checks=0,transitions=0;
    std::string_view failedCheck="admission",phase="setup";
    std::string actualColor,expectedColor;
    std::vector<std::string> lightOracle,darkOracle;
    try{
        if(!smokeThemeBrushesOnly||!smoke||smokeDirectory.empty()||!profileId.starts_with(L"smoke-")||!settings)
            throw std::runtime_error("isolated theme admission");
        auto rootDir=smokeDirectory/L"theme-root",stateDir=smokeDirectory/L"theme-state";
        if(!fs::create_directory(rootDir)||!fs::create_directory(stateDir))throw std::runtime_error("theme fixture directories occupied");
        auto owner=Grid();owner.Padding({12,12,12,12});owner.ColumnSpacing(12);
        col_def(owner,GridUnitType::Pixel,320);col_def(owner,GridUnitType::Star);
        owner.RequestedTheme(ElementTheme::Light);
        auto left=StackPanel();left.Spacing(8);owner.Children().Append(left);
        auto mainText=text(L"Theme resource fixture",16,true);
        auto mainCard=card(mainText);left.Children().Append(mainCard);
        auto mainDivider=separator();left.Children().Append(mainDivider);
        settingsStatus=text(L"Isolated semantic status",14);left.Children().Append(settingsStatus);
        auto wizardOwner=Grid();Grid::SetColumn(wizardOwner,1);owner.Children().Append(wizardOwner);

        // Independent oracle: real WinUI XAML ThemeResource expressions in the
        // very same attached subtree. No call to the product lookup helper,
        // no hard-coded product fallback table, no injected sentinel dictionary.
        enum Resource : unsigned {CardBg,CardStroke,Divider,Primary,Secondary,
            AccentText,AccentFill,Critical,Caution,Success,Base,Layer,Subtle,Count};
        constexpr wchar_t const* keys[Count]={
            L"CardBackgroundFillColorDefaultBrush",L"CardStrokeColorDefaultBrush",
            L"DividerStrokeColorDefaultBrush",L"TextFillColorPrimaryBrush",L"TextFillColorSecondaryBrush",
            L"AccentTextFillColorPrimaryBrush",L"AccentFillColorDefaultBrush",
            L"SystemFillColorCriticalBrush",L"SystemFillColorCautionBrush",L"SystemFillColorSuccessBrush",
            L"SolidBackgroundFillColorBaseBrush",L"LayerFillColorDefaultBrush",L"SubtleFillColorSecondaryBrush"};
        std::wstring xaml=LR"(<StackPanel xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Orientation="Horizontal" HorizontalAlignment="Left" VerticalAlignment="Top" IsHitTestVisible="False" Opacity="0.01">)";
        for(auto key:keys){
            xaml+=LR"(<Border Width="1" Height="1" Background="{ThemeResource )";
            xaml+=key;xaml+=LR"(}"/>)";
        }
        xaml+=L"</StackPanel>";
        auto oracle=Markup::XamlReader::Load(hstring(xaml)).as<StackPanel>();
        owner.Children().Append(oracle);
        settings.Content(owner);

        // Actual capacity controls, synthetic report values only. The real
        // card's theme-changed handler calls apply_dual_capacity(), using
        // this same window. Never click or invoke its refresh action.
        dualCapacityScope={};dualCapacityScope.mode=0;
        dualCapacityScope.workspace_root=rootDir.wstring();
        dualRemoteReport={};dualRemoteReport.state=L"error";dualRemoteReport.error=L"synthetic fixture";
        dualLocalReport={};dualLocalReport.state=L"ok";dualLocalReport.valid=true;
        dualLocalReport.source=L"local-volume";dualLocalReport.has_total=true;dualLocalReport.has_used=true;
        dualLocalReport.has_free=true;dualLocalReport.total=100;dualLocalReport.used=95;dualLocalReport.free=5;
        auto capacityControl=make_dual_capacity_view(dualCapacitySettings,true,true);
        left.Children().Append(capacityControl);
        apply_dual_capacity();
        if(dualCapacitySettings.refresh)dualCapacitySettings.refresh.IsEnabled(false);

        // Actual production WizardUi with no host operations capable of I/O.
        setup_ui::Host host;
        host.theme=[owner]{return owner.ActualTheme();};
        auto wizard=std::make_shared<setup_ui::WizardUi>(std::move(host));
        wizard->build(wizardOwner);
        setup_ui::Initial initial{};initial.root=rootDir.wstring();initial.state=stateDir.wstring();
        wizard->open(initial);wizard->choose_mode(setup_ui::Mode::Server);
        auto wizardRoot=wizard->root().as<Grid>();
        auto wizardPanel=wizardRoot.Children().GetAt(0).as<Border>();
        auto selected=wizard->mode_card(0),idle=wizard->mode_card(1);
        if(!selected||!idle||!wizard->title_block()||!wizard->error_block())throw std::runtime_error("wizard fixture controls missing");
        auto selectedRadio=wizard->mode_button(0);
        auto selectedContent=selectedRadio.Content().as<Grid>();
        auto selectedIcon=selectedContent.Children().GetAt(0).as<FontIcon>();

        // Test the actual per-window theme changes, including switching back.
        auto readColor=[](Brush const& value)->Windows::UI::Color{
            auto solid=value.try_as<SolidColorBrush>();
            if(!solid)throw std::runtime_error("theme resource is not a SolidColorBrush");
            return solid.Color();
        };
        auto hexColor=[](Windows::UI::Color c){
            static constexpr char alphabet[]="0123456789ABCDEF";
            std::string out="#";
            for(uint8_t n:{c.A,c.R,c.G,c.B}){out+=alphabet[n>>4];out+=alphabet[n&15];}
            return out;
        };
        auto oracleColor=[&](unsigned index){
            return readColor(oracle.Children().GetAt(index).as<Border>().Background());
        };
        auto check=[&](char const* id,Brush const& actual,unsigned key){
            failedCheck=id;actualColor.clear();expectedColor.clear();
            expectedColor=hexColor(oracleColor(key));actualColor=hexColor(readColor(actual));
            auto opacityDifference=actual.Opacity()-oracle.Children().GetAt(key).as<Border>().Background().Opacity();
            if(opacityDifference<0)opacityDifference=-opacityDifference;
            if(actualColor!=expectedColor||opacityDifference>0.001)throw std::runtime_error("actual theme brush differs from attached XAML ThemeResource");
            ++checks;
        };
        for(auto theme:{ElementTheme::Light,ElementTheme::Dark,ElementTheme::Light}){
            phase=theme==ElementTheme::Dark?"dark":(transitions==0?"initial-light":"return-light");
            failedCheck="actual-theme-layout";actualColor.clear();expectedColor.clear();
            owner.RequestedTheme(theme);
            // Wait for the genuine ActualTheme and XAML theme resource refresh.
            // Main card and divider plus capacity card retain production hooks.
            bool ready=false;
            for(int i=0;i<60;++i){
                co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                owner.UpdateLayout();
                if(owner.ActualTheme()!=theme||oracle.ActualTheme()!=theme||mainCard.ActualTheme()!=theme||
                   dualCapacitySettings.card.ActualTheme()!=theme)continue;
                try{
                    auto primary=oracleColor(Primary);
                    // Prove the oracle really switched, not a stale bare Light
                    // dictionary or an absent/unloaded ThemeResource expression.
                    bool lightPrimary=primary.R<64&&primary.G<64&&primary.B<64;
                    bool darkPrimary=primary.R>191&&primary.G>191&&primary.B>191;
                    if((theme==ElementTheme::Light&&!lightPrimary)||(theme==ElementTheme::Dark&&!darkPrimary))continue;
                    for(unsigned k=0;k<Count;++k)(void)oracleColor(k);
                    if(mainCard.ActualWidth()<=0||dualCapacitySettings.card.ActualWidth()<=0||
                       wizardRoot.ActualWidth()<=0||owner.ActualWidth()<=0)continue;
                    ready=true;break;
                }catch(...){}
            }
            if(!ready)throw std::runtime_error("real requested theme or oracle did not settle");
            // This is the same actual WizardUi application used by the
            // production settings theme callback, not a test paint override.
            wizard->apply_theme(owner.ActualTheme());
            co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            owner.UpdateLayout();
            if(wizardRoot.ActualTheme()!=theme||selected.ActualTheme()!=theme||idle.ActualTheme()!=theme)
                throw std::runtime_error("wizard actual theme did not settle");
            std::vector<std::string> colors;
            for(unsigned k=0;k<Count;++k)colors.push_back(hexColor(oracleColor(k)));
            if(theme==ElementTheme::Dark){
                darkOracle=colors;
                if(darkOracle.size()!=lightOracle.size()||darkOracle[Primary]==lightOracle[Primary]||
                   darkOracle[CardBg]==lightOracle[CardBg]||darkOracle[CardStroke]==lightOracle[CardStroke])
                    throw std::runtime_error("Light/Dark oracle did not change");
            }else if(transitions==0)lightOracle=colors;
            else if(colors!=lightOracle)throw std::runtime_error("return to Light did not restore actual theme resources");

            check("main-card-background",mainCard.Background(),CardBg);
            check("main-card-stroke",mainCard.BorderBrush(),CardStroke);
            check("main-primary-foreground",mainText.Foreground(),Primary);
            check("main-divider",mainDivider.Background(),Divider);
            for(auto kind:{1,2,3}){
                settingsStatusKind=kind;apply_settings_status_style();
                check(kind==1?"main-status-success":kind==2?"main-status-critical":"main-status-caution",
                    settingsStatus.Foreground(),kind==1?Success:kind==2?Critical:Caution);
            }
            // Observe the actual capacity surface once its existing theme
            // change subscription has applied the synthetic report.
            auto const& cap=dualCapacitySettings;
            check("capacity-card-background",cap.card.Background(),CardBg);
            check("capacity-card-border",cap.card.BorderBrush(),CardStroke);
            check("capacity-divider",cap.divider.Background(),Divider);
            check("capacity-refresh-foreground",cap.refreshIcon.Foreground(),Secondary);
            check("capacity-remote-error-icon",cap.remote.icon.Foreground(),Critical);
            check("capacity-remote-error-text",cap.remote.summary.Foreground(),Critical);
            check("capacity-local-warning-icon",cap.local.icon.Foreground(),Caution);
            check("capacity-local-warning-bar",cap.local.bar.Foreground(),Caution);
            check("capacity-local-secondary",cap.local.summary.Foreground(),Secondary);
            if(cap.local.bar.Visibility()!=Visibility::Visible||cap.local.bar.Value()<90.0)
                throw std::runtime_error("warning fixture did not exercise actual visible progress");

            check("wizard-root-background",wizardRoot.Background(),Base);
            check("wizard-panel-background",wizardPanel.Background(),Layer);
            check("wizard-panel-border",wizardPanel.BorderBrush(),CardStroke);
            check("wizard-selected-background",selected.Background(),Subtle);
            check("wizard-selected-border",selected.BorderBrush(),AccentFill);
            check("wizard-selected-accent-icon",selectedIcon.Foreground(),AccentText);
            check("wizard-idle-background",idle.Background(),CardBg);
            check("wizard-idle-border",idle.BorderBrush(),CardStroke);
            check("wizard-title-foreground",wizard->title_block().Foreground(),Primary);
            check("wizard-error-foreground",wizard->error_block().Foreground(),Critical);
            ++transitions;
        }
        failedCheck="complete";phase="complete";
        passed=transitions==3&&checks==78;
    }catch(winrt::hresult_error const&){passed=false;}
    catch(...){passed=false;}
    // Fixed-only observations, not a screenshot or a full settings navigation
    // / provider acceptance. Preserve the isolated receipt for low-seat QA.
    if(!smokeDirectory.empty()&&profileId.starts_with(L"smoke-")){
        smokeRetainDirectory=true;
        auto path=smokeDirectory/L"theme-brushes-result.json";
        auto file=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(file!=INVALID_HANDLE_VALUE){
            std::string result=R"({"scope":"isolated_actual_winui_theme_brushes","passed":)";
            result+=passed?"true":"false";
            result+=",\"transitions\":"+std::to_string(transitions)+",\"brush_checks\":"+std::to_string(checks);
            result+=",\"phase\":\""+std::string(phase)+"\",\"check\":\""+std::string(failedCheck)+"\",\"actual\":\""+actualColor+"\",\"expected\":\""+expectedColor+"\"";
            if(lightOracle.size()==13&&darkOracle.size()==13){
                result+=",\"oracle_light\":{\"card\":\""+lightOracle[0]+"\",\"stroke\":\""+lightOracle[1]+"\",\"primary\":\""+lightOracle[3]+"\",\"critical\":\""+lightOracle[7]+"\"}";
                result+=",\"oracle_dark\":{\"card\":\""+darkOracle[0]+"\",\"stroke\":\""+darkOracle[1]+"\",\"primary\":\""+darkOracle[3]+"\",\"critical\":\""+darkOracle[7]+"\"}";
            }
            result+=R"(,"real_xaml_theme_resource_oracle":true,"synthetic_capacity":true,"actual_sync_agent":false,"provider_tested":false,"full_settings_navigation":false,"pixel_tested":false})";
            DWORD written{};auto saved=WriteFile(file,result.data(),static_cast<DWORD>(result.size()),&written,nullptr)&&written==result.size()&&FlushFileBuffers(file);
            CloseHandle(file);passed=passed&&saved;
        }else passed=false;
    }else passed=false;
    smokePassed=passed;trace(passed?"theme brushes smoke: PASS":"theme brushes smoke: HOLD/RED");
    try{settings.Close();}catch(...){smokePassed=false;}
    Application::Current().Exit();
}
