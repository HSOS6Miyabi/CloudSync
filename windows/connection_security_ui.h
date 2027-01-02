#pragma once
// Common connection card shared by ordinary, SDK, and native server forms.
#include "connection_security_settings.h"

namespace connection_security_card_ui {
// This visual header is instantiated in main.cpp's private UI namespace.
// The pure settings contract is global and is also included by standalone
// C++ tests and backend-specific configuration parsers.
using ::connection_security_ui::Settings;
using ::connection_security_ui::Transport;
using ::connection_security_ui::Options;
using ::connection_security_ui::keys;
using ::connection_security_ui::supported;
using ::connection_security_ui::from_options;
using ::connection_security_ui::write_options;
inline constexpr std::array<wchar_t const*,4> automationIds{
    L"ConnectionSecurityIgnoreTls",L"ConnectionSecurityFollowRedirects",
    L"ConnectionSecurityAllowExternalRedirects",L"ConnectionSecurityForwardCredentials"
};
using JsonObject=Windows::Data::Json::JsonObject;
using JsonValue=Windows::Data::Json::JsonValue;
inline Settings from_json_options(JsonObject const& options){
    Options values;
    for(auto key:keys)if(options.HasKey(key))
        values.emplace(key,std::wstring(options.GetNamedString(key)));
    return from_options(values);
}
inline void reject_json_credentials(JsonObject const& credentials){
    for(auto key:keys)if(credentials.HasKey(key))
        throw std::runtime_error("Connection security options cannot be environment credential references");
}
inline void write_json_options(JsonObject const& options,Settings const& settings,Transport transport){
    for(size_t i=0;i<keys.size();++i)
        if(supported(transport,i))
            options.Insert(keys[i],JsonValue::CreateStringValue(settings.flags[i]?L"true":L"false"));
}
inline hstring caption(Transport transport,size_t i){
    switch(i){
    case 0:
        if(transport==Transport::Ssh)
            return ui::chinese()?L"忽略 SSH 主机指纹变更":L"Ignore SSH host fingerprint changes";
        return ui::chinese()?L"忽略 TLS 证书错误":L"Ignore TLS certificate errors";
    case 1:return ui::chinese()?L"跟随重定向":L"Follow redirects";
    case 2:return ui::chinese()?L"允许重定向到外域":L"Allow redirects to external domains";
    default:return ui::chinese()?L"允许转发凭据":L"Allow credential forwarding";
    }
}
inline hstring explanation(Transport transport){
    switch(transport){
    case Transport::Ssh:
        return ui::chinese()
            ?L"仅第一项适用于 SFTP/SSH。默认严格验证远程主机指纹；忽略指纹变化可能导致中间人攻击。不会修改 known_hosts。HTTP 重定向选项不生效。"
            :L"Only the first option applies to SFTP/SSH. Host fingerprints are checked strictly by default; ignoring changes can expose the connection to interception. known_hosts is not modified. HTTP redirect options do not apply.";
    case Transport::Ftps:
        return ui::chinese()
            ?L"仅第一项适用于 FTPS。忽略证书错误可能导致中间人攻击。HTTP 重定向选项不生效。"
            :L"Only the first option applies to FTPS. Ignoring certificate errors can expose the connection to interception. HTTP redirect options do not apply.";
    case Transport::NoTls:
        return ui::chinese()?L"此存储协议不使用 TLS 或 HTTP 重定向；这些设置不生效。"
            :L"This storage protocol uses neither TLS nor HTTP redirects; these options do not apply.";
    default:
        return ui::chinese()
            ?L"忽略证书错误可能导致中间人攻击。默认不向重定向目标转发凭据；如启用跟随重定向、外域重定向及凭据转发，凭据可能发送至任意重定向目标域名。"
            :L"Ignoring certificate errors can expose the connection to interception. Credentials are not forwarded to redirects by default. Enabling redirects, external redirects and credential forwarding can send credentials to any redirect destination domain.";
    }
}
struct Card {
    Transport transport;
    StackPanel panel;
    std::array<CheckBox,4> controls{nullptr,nullptr,nullptr,nullptr};
    explicit Card(Transport selected):transport(selected){
        panel.Spacing(6);
        TextBlock heading;heading.Text(ui::chinese()?L"连接安全":L"Connection security");
        heading.FontSize(15);heading.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
        heading.TextWrapping(TextWrapping::Wrap);
        panel.Children().Append(heading);
        Grid grid;grid.ColumnSpacing(12);grid.RowSpacing(4);
        for(int n=0;n<2;++n){
            ColumnDefinition col;col.Width({1,GridUnitType::Star});grid.ColumnDefinitions().Append(col);
            RowDefinition row;row.Height({1,GridUnitType::Auto});grid.RowDefinitions().Append(row);
        }
        for(size_t i=0;i<keys.size();++i){
            CheckBox box;box.MinWidth(0);box.HorizontalAlignment(HorizontalAlignment::Stretch);
            box.VerticalAlignment(VerticalAlignment::Top);
            box.HorizontalContentAlignment(HorizontalAlignment::Stretch);
            TextBlock label;label.Text(caption(transport,i));label.TextWrapping(TextWrapping::Wrap);
            box.Content(label);
            box.IsEnabled(supported(transport,i));
            Automation::AutomationProperties::SetName(box,caption(transport,i));
            Automation::AutomationProperties::SetAutomationId(box,automationIds[i]);
            Grid::SetRow(box,static_cast<int>(i/2));Grid::SetColumn(box,static_cast<int>(i%2));
            grid.Children().Append(box);controls[i]=box;
        }
        panel.Children().Append(grid);
        auto note=raw_subdued(explanation(transport));note.TextWrapping(TextWrapping::Wrap);
        panel.Children().Append(note);
        set(Settings{});
    }
    void set(Settings const& values)const{
        for(size_t i=0;i<keys.size();++i)controls[i].IsChecked(values.flags[i]);
    }
    Settings value()const{
        Settings values;
        for(size_t i=0;i<keys.size();++i)
            values.flags[i]=controls[i].IsChecked()&&controls[i].IsChecked().Value();
        return values;
    }
    void save(Options& options)const{write_options(options,value(),transport);}
    void save(JsonObject const& options)const{write_json_options(options,value(),transport);}
};
} // namespace connection_security_card_ui
