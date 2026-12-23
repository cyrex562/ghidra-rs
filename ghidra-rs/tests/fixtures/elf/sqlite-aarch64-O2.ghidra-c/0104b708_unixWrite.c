
undefined8 unixWrite(long param_1,long param_2,uint param_3,long param_4)

{
  int __fd;
  __off64_t _Var1;
  ulong uVar2;
  int *piVar3;
  undefined8 uVar4;
  int iVar5;
  int iVar6;
  
  do {
    __fd = *(int *)(param_1 + 0x18);
LAB_0104b738:
    _Var1 = lseek64(__fd,param_4,0);
    if (_Var1 < 0) {
      piVar3 = __errno_location();
      iVar5 = *piVar3;
      iVar6 = -1;
      goto LAB_0104b7a8;
    }
    uVar2 = (*(code *)PTR_write_01118820)(__fd,param_2,param_3 & 0x1ffff);
    iVar6 = (int)uVar2;
    if (iVar6 < 0) break;
    if ((param_3 - iVar6 == 0 || (int)param_3 < iVar6) || (iVar6 == 0)) {
      if (iVar6 < (int)param_3) {
LAB_0104b7bc:
        uVar4 = 0xd;
        *(undefined4 *)(param_1 + 0x20) = 0;
      }
      else {
LAB_0104b7e0:
        uVar4 = 0;
      }
      return uVar4;
    }
    param_4 = (uVar2 & 0x7fffffff) + param_4;
    param_2 = param_2 + (uVar2 & 0x7fffffff);
    param_3 = param_3 - iVar6;
  } while( true );
  piVar3 = __errno_location();
  iVar5 = *piVar3;
  if (iVar5 != 4) {
LAB_0104b7a8:
    *(int *)(param_1 + 0x20) = iVar5;
    if ((int)param_3 <= iVar6) goto LAB_0104b7e0;
    if (iVar5 != 0x1c) {
      return 0x30a;
    }
    goto LAB_0104b7bc;
  }
  goto LAB_0104b738;
}

