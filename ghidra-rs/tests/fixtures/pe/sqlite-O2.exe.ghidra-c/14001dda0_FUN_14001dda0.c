
undefined8 FUN_14001dda0(longlong param_1,uint param_2)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  undefined4 uVar4;
  int iVar5;
  undefined8 uVar6;
  byte bVar7;
  byte bVar8;
  bool bVar9;
  bool bVar10;
  ulonglong in_stack_ffffffffffffff78;
  uint uVar12;
  ulonglong uVar11;
  undefined8 local_78;
  undefined8 uStack_70;
  ulonglong local_68;
  undefined8 uStack_60;
  
  bVar8 = *(byte *)(param_1 + 0x18);
  if ((int)param_2 <= (int)(uint)bVar8) {
    return 0;
  }
  if ((1 < param_2) && ((*(byte *)(param_1 + 0x1c) & 2) != 0)) {
    return 0xf0a;
  }
  if (bVar8 == 0) {
LAB_14001ddfe:
    uStack_60 = 0;
    local_78 = 0;
    uStack_70 = 0;
    local_68 = (ulonglong)DAT_14011ca20;
    in_stack_ffffffffffffff78 = in_stack_ffffffffffffff78 & 0xffffffff00000000;
    iVar5 = 0;
    iVar2 = (*(code *)PTR_LockFileEx_14011c488)
                      (*(undefined8 *)(param_1 + 0x10),3,0,1,in_stack_ffffffffffffff78,&local_78);
    if (iVar2 != 0) goto LAB_14001de47;
    iVar5 = (*(code *)PTR_GetLastError_14011c278)();
    if (iVar5 == 6) {
LAB_14001decc:
      *(undefined4 *)(param_1 + 0x20) = 6;
      return 0xf0a;
    }
    (*(code *)PTR_Sleep_14011c530)(1);
    uStack_60 = 0;
    local_78 = 0;
    uStack_70 = 0;
    local_68 = (ulonglong)DAT_14011ca20;
    in_stack_ffffffffffffff78 = in_stack_ffffffffffffff78 & 0xffffffff00000000;
    iVar2 = (*(code *)PTR_LockFileEx_14011c488)
                      (*(undefined8 *)(param_1 + 0x10),3,0,1,in_stack_ffffffffffffff78,&local_78);
    if (iVar2 != 0) goto LAB_14001de47;
    iVar5 = (*(code *)PTR_GetLastError_14011c278)();
    if (iVar5 == 6) goto LAB_14001decc;
    (*(code *)PTR_Sleep_14011c530)(1);
    uStack_60 = 0;
    local_78 = 0;
    uStack_70 = 0;
    local_68 = (ulonglong)DAT_14011ca20;
    in_stack_ffffffffffffff78 = in_stack_ffffffffffffff78 & 0xffffffff00000000;
    iVar2 = (*(code *)PTR_LockFileEx_14011c488)
                      (*(undefined8 *)(param_1 + 0x10),3,0,1,in_stack_ffffffffffffff78,&local_78);
    if (iVar2 != 0) goto LAB_14001de47;
    iVar5 = (*(code *)PTR_GetLastError_14011c278)();
    if (iVar5 == 6) goto LAB_14001decc;
    iVar5 = (*(code *)PTR_GetLastError_14011c278)();
    bVar10 = param_2 == 1;
    bVar9 = true;
    iVar2 = 0;
LAB_14001e0e2:
    bVar1 = (bool)(param_2 != 4 | bVar9);
    bVar7 = 3;
    if (bVar1) {
      bVar7 = bVar8;
    }
    bVar8 = bVar7;
    if ((bool)(iVar2 != 0 & bVar10 & bVar1)) {
      uStack_60 = 0;
      local_78 = 0;
      uStack_70 = 0;
      local_68 = (ulonglong)DAT_14011ca20;
      (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x10),0,1,0,&local_78);
      uVar6 = 0;
      if (!bVar9) goto LAB_14001e14f;
    }
    else if (!bVar9) {
      uVar6 = 0;
      goto LAB_14001e14f;
    }
  }
  else {
    iVar2 = 0;
    iVar5 = 0;
    if (bVar8 < 3 && param_2 == 4) goto LAB_14001ddfe;
LAB_14001de47:
    if (param_2 == 4) {
      FUN_14001f950(param_1);
      uStack_60 = 0;
      local_78 = 0;
      uStack_70 = 0;
      local_68 = (ulonglong)(DAT_14011ca20 + 2);
      uVar11 = in_stack_ffffffffffffff78 & 0xffffffff00000000;
      iVar5 = (*(code *)PTR_LockFileEx_14011c488)
                        (*(undefined8 *)(param_1 + 0x10),3,0,0x1fe,uVar11,&local_78);
      uVar6 = 0;
      bVar7 = 4;
      if (iVar5 != 0) goto LAB_14001e14f;
      iVar5 = (*(code *)PTR_GetLastError_14011c278)();
      uStack_60 = 0;
      local_78 = 0;
      uStack_70 = 0;
      local_68 = (ulonglong)(DAT_14011ca20 + 2);
      iVar2 = (*(code *)PTR_LockFileEx_14011c488)
                        (*(undefined8 *)(param_1 + 0x10),1,0,0x1fe,uVar11 & 0xffffffff00000000,
                         &local_78);
      bVar8 = 3;
      if (iVar2 == 0) {
        (*(code *)PTR_GetLastError_14011c278)();
      }
    }
    else {
      uVar12 = (uint)(in_stack_ffffffffffffff78 >> 0x20);
      if (param_2 != 2) {
        if (param_2 != 1) {
          uVar6 = 0;
          bVar7 = bVar8;
          goto LAB_14001e14f;
        }
        uStack_60 = 0;
        local_78 = 0;
        uStack_70 = 0;
        local_68 = (ulonglong)(DAT_14011ca20 + 2);
        iVar3 = (*(code *)PTR_LockFileEx_14011c488)
                          (*(undefined8 *)(param_1 + 0x10),1,0,0x1fe,(ulonglong)uVar12 << 0x20,
                           &local_78);
        bVar9 = iVar3 == 0;
        if (bVar9) {
          uVar4 = (*(code *)PTR_GetLastError_14011c278)();
          *(undefined4 *)(param_1 + 0x20) = uVar4;
          iVar5 = (*(code *)PTR_GetLastError_14011c278)();
        }
        else {
          bVar8 = 1;
        }
        bVar10 = true;
        goto LAB_14001e0e2;
      }
      uStack_60 = 0;
      local_78 = 0;
      uStack_70 = 0;
      local_68 = (ulonglong)(DAT_14011ca20 + 1);
      iVar5 = (*(code *)PTR_LockFileEx_14011c488)
                        (*(undefined8 *)(param_1 + 0x10),3,0,1,(ulonglong)uVar12 << 0x20,&local_78);
      uVar6 = 0;
      bVar7 = 2;
      if (iVar5 != 0) goto LAB_14001e14f;
      iVar5 = (*(code *)PTR_GetLastError_14011c278)();
    }
  }
  *(int *)(param_1 + 0x20) = iVar5;
  uVar6 = 5;
  bVar7 = bVar8;
LAB_14001e14f:
  *(byte *)(param_1 + 0x18) = bVar7;
  return uVar6;
}

