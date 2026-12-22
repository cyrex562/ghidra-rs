
int seekAndWriteFd(int param_1,__off64_t param_2,undefined8 param_3,uint param_4,int *param_5)

{
  int iVar1;
  __off64_t _Var2;
  int *piVar3;
  
  do {
    _Var2 = lseek64(param_1,param_2,0);
    if (_Var2 < 0) {
      iVar1 = -1;
      break;
    }
    iVar1 = (*(code *)PTR_write_004db310)(param_1,param_3,param_4 & 0x1ffff);
    if (-1 < iVar1) {
      return iVar1;
    }
    piVar3 = __errno_location();
  } while (*piVar3 == 4);
  piVar3 = __errno_location();
  *param_5 = *piVar3;
  return iVar1;
}

