
/* Library Function - Multiple Matches With Same Base Name
    void __cdecl std::_Deallocate<4,0>(void *,unsigned int)
    void __cdecl std::_Deallocate<8,0>(void *,unsigned int)
   
   Libraries: Visual Studio 2019 Debug, Visual Studio 2019 Release */

void __cdecl _Deallocate<>(void *param_1,uint param_2)

{
  void *local_10;
  undefined1 *puStack_c;
  undefined4 uStack_8;
  
  uStack_8 = 0xffffffff;
  puStack_c = &LAB_004056f0;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  if (0xfff < param_2) {
    FUN_00403790((int *)&param_1,(int *)&param_2);
  }
  FUN_00404600(param_1);
  ExceptionList = local_10;
  return;
}

