
/* Library Function - Multiple Matches With Same Base Name
    public: char const * __ptr64 __cdecl std::_String_val<struct std::_Simple_types<char>
   >::_Myptr(void)const __ptr64
    public: unsigned short const * __ptr64 __cdecl std::_String_val<struct
   std::_Simple_types<unsigned short> >::_Myptr(void)const __ptr64
    public: wchar_t const * __ptr64 __cdecl std::_String_val<struct std::_Simple_types<wchar_t>
   >::_Myptr(void)const __ptr64
   
   Library: Visual Studio 2019 Release */

undefined8 * Myptr(undefined8 *param_1)

{
  bool bVar1;
  undefined8 *local_18;
  
  bVar1 = FUN_140004440((longlong)param_1);
  local_18 = param_1;
  if (bVar1) {
    local_18 = (undefined8 *)FUN_1400024d0(*param_1);
  }
  return local_18;
}

