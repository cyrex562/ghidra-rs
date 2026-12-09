
/* Library Function - Multiple Matches With Same Base Name
    void __cdecl std::_Construct_in_place<char *,char * const &>(char * &,char * const &)
    void __cdecl std::_Construct_in_place<unsigned short *,unsigned short * const &>(unsigned short
   * &,unsigned short * const &)
    void __cdecl std::_Construct_in_place<wchar_t *,wchar_t * const &>(wchar_t * &,wchar_t * const
   &)
   
   Libraries: Visual Studio 2019 Debug, Visual Studio 2019 Release */

void __cdecl _Construct_in_place<>(undefined4 param_1,undefined4 param_2)

{
  undefined4 uVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  
  uVar1 = FUN_004021d0(param_1);
  puVar2 = (undefined4 *)FUN_00403460(4,uVar1);
  puVar3 = (undefined4 *)FUN_004021d0(param_2);
  *puVar2 = *puVar3;
  return;
}

