
/* Library Function - Multiple Matches With Same Base Name
    void __cdecl std::_Construct_in_place<char * __ptr64,char * __ptr64 const & __ptr64>(char *
   __ptr64 & __ptr64,char * __ptr64 const & __ptr64)
    void __cdecl std::_Construct_in_place<unsigned short * __ptr64,unsigned short * __ptr64 const &
   __ptr64>(unsigned short * __ptr64 & __ptr64,unsigned short * __ptr64 const & __ptr64)
    void __cdecl std::_Construct_in_place<wchar_t * __ptr64,wchar_t * __ptr64 const &
   __ptr64>(wchar_t * __ptr64 & __ptr64,wchar_t * __ptr64 const & __ptr64)
   
   Libraries: Visual Studio 2019 Debug, Visual Studio 2019 Release */

void _Construct_in_place<>(undefined8 param_1,undefined8 param_2)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  
  uVar1 = FUN_1400024d0(param_1);
  puVar2 = (undefined8 *)FUN_140003c10(8,uVar1);
  puVar3 = (undefined8 *)FUN_1400024d0(param_2);
  *puVar2 = *puVar3;
  return;
}

