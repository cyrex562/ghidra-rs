
undefined8 unixAccess(undefined8 param_1,undefined8 param_2,int param_3,uint *param_4)

{
  int iVar1;
  uint uVar2;
  undefined1 auStack_a0 [16];
  uint local_90;
  long local_70;
  
  if (param_3 == 0) {
    iVar1 = (*(code *)PTR_stat64_01118778)(param_2,auStack_a0);
    if (iVar1 == 0) {
      uVar2 = (uint)((local_90 & 0xf000) != 0x8000 || 0 < local_70);
    }
    else {
      uVar2 = 0;
    }
  }
  else {
    iVar1 = (*(code *)PTR_access_01118748)(param_2,6);
    uVar2 = (uint)(iVar1 == 0);
  }
  *param_4 = uVar2;
  return 0;
}

