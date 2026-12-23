
undefined8 FUN_14001e370(longlong param_1,uint *param_2)

{
  uint uVar1;
  int iVar2;
  ulonglong in_stack_ffffffffffffff98;
  undefined8 local_58;
  undefined8 uStack_50;
  ulonglong local_48;
  undefined8 uStack_40;
  
  uVar1 = 1;
  if (*(byte *)(param_1 + 0x18) < 2) {
    uStack_40 = 0;
    local_58 = 0;
    uStack_50 = 0;
    local_48 = (ulonglong)(DAT_14011ca20 + 1);
    iVar2 = (*(code *)PTR_LockFileEx_14011c488)
                      (*(undefined8 *)(param_1 + 0x10),1,0,1,
                       in_stack_ffffffffffffff98 & 0xffffffff00000000,&local_58);
    if (iVar2 != 0) {
      uStack_40 = 0;
      local_58 = 0;
      uStack_50 = 0;
      local_48 = (ulonglong)(DAT_14011ca20 + 1);
      (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x10),0,1,0,&local_58);
    }
    uVar1 = (uint)(iVar2 == 0);
  }
  *param_2 = uVar1;
  return 0;
}

