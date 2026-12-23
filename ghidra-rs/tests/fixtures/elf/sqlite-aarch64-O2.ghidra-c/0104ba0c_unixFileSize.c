
undefined8 unixFileSize(long param_1,long *param_2)

{
  long lVar1;
  undefined8 uVar2;
  int *piVar3;
  undefined1 auStack_a0 [48];
  long local_70;
  
  uVar2 = (*(code *)PTR_fstat64_01118790)(*(undefined4 *)(param_1 + 0x18),auStack_a0);
  if ((int)uVar2 == 0) {
    lVar1 = 0;
    if (local_70 != 1) {
      lVar1 = local_70;
    }
    *param_2 = lVar1;
  }
  else {
    piVar3 = __errno_location();
    uVar2 = 0x70a;
    *(int *)(param_1 + 0x20) = *piVar3;
  }
  return uVar2;
}

