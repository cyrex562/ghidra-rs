
/* Library Function - Single Match
    __except_handler4
   
   Library: Visual Studio 2019 Release */

void __cdecl
__except_handler4(int *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  
  iVar1 = FUN_00403c60(*param_1);
  *param_1 = iVar1;
  except_handler4_common(&DAT_004050c0,__security_check_cookie,param_1,param_2,param_3,param_4);
  return;
}

