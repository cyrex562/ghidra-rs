
undefined8 FUN_14000f8f0(longlong param_1,longlong param_2)

{
  longlong *plVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  undefined8 uVar9;
  longlong lVar10;
  longlong lVar11;
  
  uVar9 = 1;
  if (*(short *)(param_1 + 0x20) == *(short *)(param_2 + 0x20)) {
    if (*(int *)(param_2 + 0x11c) != 0) {
      *(uint *)(param_2 + 0xd0) = *(uint *)(param_2 + 0xd0) & 0xfffffffc | 1;
    }
    if (*(int *)(param_1 + 0x11c) != 0) {
      *(uint *)(param_1 + 0xd0) = *(uint *)(param_1 + 0xd0) & 0xfffffffc | 1;
    }
    if (0 < *(short *)(param_1 + 0x20)) {
      lVar10 = 0;
      lVar11 = 0;
      do {
        lVar3 = *(longlong *)(param_2 + 0x88);
        plVar2 = (longlong *)(lVar3 + lVar10);
        lVar4 = *(longlong *)(param_1 + 0x88);
        if (((*(byte *)(lVar3 + 9 + lVar10) & 0x24) != 0) || (*(int *)(lVar3 + 0x20 + lVar10) != 0))
        {
          FUN_140032b50(plVar2);
        }
        plVar1 = (longlong *)(lVar4 + lVar10);
        plVar2[6] = plVar1[6];
        lVar3 = *plVar1;
        lVar5 = plVar1[1];
        lVar6 = plVar1[2];
        lVar7 = plVar1[3];
        lVar8 = plVar1[5];
        plVar2[4] = plVar1[4];
        plVar2[5] = lVar8;
        plVar2[2] = lVar6;
        plVar2[3] = lVar7;
        *plVar2 = lVar3;
        plVar2[1] = lVar5;
        *(undefined2 *)(lVar4 + 8 + lVar10) = 1;
        *(undefined4 *)(lVar4 + 0x20 + lVar10) = 0;
        lVar11 = lVar11 + 1;
        lVar10 = lVar10 + 0x38;
      } while (lVar11 < *(short *)(param_1 + 0x20));
    }
    uVar9 = 0;
  }
  return uVar9;
}

