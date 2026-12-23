
undefined8 FUN_14001ef40(longlong param_1,int param_2,undefined8 param_3,ulonglong param_4)

{
  longlong *plVar1;
  longlong lVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  undefined4 uVar6;
  longlong *plVar7;
  longlong lVar8;
  uint uVar9;
  undefined1 auVar10 [16];
  undefined8 in_stack_ffffffffffffffa8;
  uint uVar11;
  undefined1 local_48 [16];
  int local_38;
  undefined1 auStack_34 [12];
  
  plVar1 = *(longlong **)(param_1 + 0x28);
  lVar2 = *plVar1;
  uVar9 = (-1 << ((byte)param_2 & 0x1f)) + (1 << ((char)param_3 + (byte)param_2 & 0x1f));
  if ((param_4 & 1) == 0) {
    lVar8 = *(longlong *)(lVar2 + 0x90);
    uVar11 = (uint)((ulonglong)in_stack_ffffffffffffffa8 >> 0x20);
    if ((param_4 & 4) != 0) {
      uVar3 = 0;
      uVar5 = 0;
      if (lVar8 != 0) {
        do {
          if ((uVar9 & *(ushort *)(lVar8 + 0x14)) != 0) {
            return 5;
          }
          uVar3 = uVar3 | *(ushort *)(lVar8 + 0x12);
          lVar8 = *(longlong *)(lVar8 + 8);
        } while (lVar8 != 0);
        uVar5 = (uint)uVar3;
      }
      if ((uVar9 & uVar5) == 0) {
        local_48 = (undefined1  [16])0x0;
        auStack_34 = SUB1612((undefined1  [16])0x0,4);
        local_38 = param_2 + 0x78;
        iVar4 = (*(code *)PTR_LockFileEx_14011c488)
                          (*(undefined8 *)(lVar2 + 0x20),1,0,param_3,(ulonglong)uVar11 << 0x20,
                           local_48);
        if (iVar4 == 0) goto LAB_14001f119;
      }
      *(ushort *)((longlong)plVar1 + 0x12) = *(ushort *)((longlong)plVar1 + 0x12) | (ushort)uVar9;
      return 0;
    }
    for (; lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 8)) {
      if ((uVar9 & *(ushort *)(lVar8 + 0x14)) != 0) {
        return 5;
      }
      if ((uVar9 & *(ushort *)(lVar8 + 0x12)) != 0) {
        return 5;
      }
    }
    local_48 = (undefined1  [16])0x0;
    auStack_34 = SUB1612((undefined1  [16])0x0,4);
    local_38 = param_2 + 0x78;
    iVar4 = (*(code *)PTR_LockFileEx_14011c488)
                      (*(undefined8 *)(lVar2 + 0x20),3,0,param_3,(ulonglong)uVar11 << 0x20,local_48)
    ;
    if (iVar4 != 0) {
      *(ushort *)((longlong)plVar1 + 0x14) = *(ushort *)((longlong)plVar1 + 0x14) | (ushort)uVar9;
      return 0;
    }
  }
  else {
    plVar7 = *(longlong **)(lVar2 + 0x90);
    if (plVar7 != (longlong *)0x0) {
      uVar3 = 0;
      do {
        if (plVar7 != plVar1) {
          uVar3 = uVar3 | *(ushort *)((longlong)plVar7 + 0x12);
        }
        plVar7 = (longlong *)plVar7[1];
      } while (plVar7 != (longlong *)0x0);
      if ((uVar9 & uVar3) != 0) goto LAB_14001f0fc;
    }
    local_48 = (undefined1  [16])0x0;
    auStack_34 = SUB1612((undefined1  [16])0x0,4);
    local_38 = param_2 + 0x78;
    iVar4 = (*(code *)PTR_UnlockFileEx_14011c578)
                      (*(undefined8 *)(lVar2 + 0x20),0,param_3,0,local_48);
    if (iVar4 != 0) {
LAB_14001f0fc:
      auVar10 = pshuflw(ZEXT416(~uVar9),ZEXT416(~uVar9),0);
      *(uint *)((longlong)plVar1 + 0x12) = auVar10._0_4_ & *(uint *)((longlong)plVar1 + 0x12);
      return 0;
    }
  }
LAB_14001f119:
  uVar6 = (*(code *)PTR_GetLastError_14011c278)();
  *(undefined4 *)(lVar2 + 0x88) = uVar6;
  return 5;
}

