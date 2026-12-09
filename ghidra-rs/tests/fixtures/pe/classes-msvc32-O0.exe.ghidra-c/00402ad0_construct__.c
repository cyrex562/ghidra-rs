
/* Library Function - Multiple Matches With Same Base Name
    public: static void __cdecl std::_Default_allocator_traits<class std::allocator<char>
   >::construct<char *,char * const &>(class std::allocator<char> &,char * * const,char * const &)
    public: static void __cdecl std::_Default_allocator_traits<class std::allocator<unsigned short>
   >::construct<unsigned short *,unsigned short * const &>(class std::allocator<unsigned short>
   &,unsigned short * * const,unsigned short * const &)
    public: static void __cdecl std::_Default_allocator_traits<class std::allocator<wchar_t>
   >::construct<wchar_t *,wchar_t * const &>(class std::allocator<wchar_t> &,wchar_t * *
   const,wchar_t * const &)
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release */

void __cdecl construct<>(undefined4 param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  
  puVar1 = (undefined4 *)FUN_00403460(4,param_2);
  puVar2 = (undefined4 *)FUN_004021d0(param_3);
  *puVar1 = *puVar2;
  return;
}

