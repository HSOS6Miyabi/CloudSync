// Source-only processor glyph display mapping. Existing registered ID1 remains
// unchanged; do not register or publish 3..6 until the actual single-vector
// owner queue and schema are independently qualified. Unknown is not clear.
namespace processor_glyph_map {
struct Spec { unsigned bit; int property; unsigned short icon; const wchar_t* label; };
inline constexpr Spec specs[]={
 {1,3,241,L"Encryption enabled / \u5DF2\u542F\u7528\u52A0\u5BC6"},
 {2,4,242,L"Compression enabled / \u5DF2\u542F\u7528\u538B\u7F29"},
 {4,5,243,L"Packing enabled / \u5DF2\u542F\u7528\u6253\u5305"},
 {8,6,244,L"Self-hosted preview enabled / \u5DF2\u542F\u7528\u81EA\u6258\u7BA1\u7F29\u7565\u56FE"},
};
constexpr unsigned short resource(bool qualified,unsigned bits,unsigned index){
 return qualified&&!(bits&~15u)&&index<4&&(bits&specs[index].bit)?specs[index].icon:0;
}
static_assert(resource(true,15,0)==241&&resource(true,15,1)==242&&resource(true,15,2)==243&&resource(true,15,3)==244);
static_assert(resource(false,15,0)==0&&resource(true,16,0)==0&&resource(true,0,0)==0&&resource(true,15,4)==0);
static_assert(specs[0].property==3&&specs[1].property==4&&specs[2].property==5&&specs[3].property==6);
}
