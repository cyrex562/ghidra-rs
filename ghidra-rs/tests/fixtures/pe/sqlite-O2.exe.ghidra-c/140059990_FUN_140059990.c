
void FUN_140059990(longlong *param_1,int param_2)

{
  undefined8 *puVar1;
  int iVar2;
  longlong lVar3;
  uint uVar4;
  longlong *plVar5;
  longlong lVar6;
  longlong lVar7;
  undefined4 uVar8;
  longlong lVar9;
  int iVar10;
  longlong lVar11;
  
  lVar7 = *param_1;
  if (((*(code **)(lVar7 + 0x1f8) == (code *)0x0) || (*(char *)(lVar7 + 0xc5) != '\0')) ||
     (*(char *)((longlong)param_1 + 0x10c) != '\0')) {
LAB_1400599c8:
    plVar5 = (longlong *)param_1[2];
    if (plVar5 == (longlong *)0x0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
      }
      plVar5 = FUN_1400119b0(param_1);
      if (plVar5 == (longlong *)0x0) {
        return;
      }
    }
    if ((param_2 != 7) && (0 < *(int *)(lVar7 + 0x28))) {
      lVar11 = 8;
      lVar9 = 0;
      do {
        lVar6 = *(longlong *)(*(longlong *)(lVar7 + 0x20) + lVar11);
        if ((lVar6 == 0) || (iVar10 = 0, (*(byte *)(*(longlong *)(lVar6 + 8) + 0x28) & 1) == 0)) {
          iVar10 = (param_2 == 9) + 1;
        }
        iVar2 = (int)plVar5[0x13];
        lVar6 = (longlong)iVar2;
        if (iVar2 < *(int *)((longlong)plVar5 + 0x9c)) {
          *(int *)(plVar5 + 0x13) = iVar2 + 1;
          lVar3 = plVar5[0x12];
          *(undefined4 *)(lVar3 + lVar6 * 0x18) = 2;
          *(int *)(lVar3 + 4 + lVar6 * 0x18) = (int)lVar9;
          *(int *)(lVar3 + 8 + lVar6 * 0x18) = iVar10;
          *(undefined4 *)(lVar3 + 0xc + lVar6 * 0x18) = 0;
          *(undefined8 *)(lVar3 + 0x10 + lVar6 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar5,2,(int)lVar9,iVar10,0);
        }
        uVar4 = 1 << ((byte)lVar9 & 0x1f);
        *(uint *)((longlong)plVar5 + 0xd4) = *(uint *)((longlong)plVar5 + 0xd4) | uVar4;
        if ((lVar9 != 1) &&
           (*(char *)(*(longlong *)(*(longlong *)(*plVar5 + 0x20) + lVar11) + 0x11) != '\0')) {
          *(uint *)(plVar5 + 0x1b) = *(uint *)(plVar5 + 0x1b) | uVar4;
        }
        lVar9 = lVar9 + 1;
        lVar11 = lVar11 + 0x20;
      } while (lVar9 < *(int *)(lVar7 + 0x28));
    }
    iVar10 = (int)plVar5[0x13];
    lVar7 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar10 + 1;
      lVar9 = plVar5[0x12];
      *(undefined1 *)(lVar9 + lVar7 * 0x18) = 1;
      puVar1 = (undefined8 *)(lVar9 + 1 + lVar7 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
      *(undefined8 *)(lVar9 + 0x10 + lVar7 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,1,0,0,0);
    }
  }
  else {
    uVar4 = (**(code **)(lVar7 + 0x1f8))
                      (*(undefined8 *)(lVar7 + 0x200),0x16,"BEGIN",0,0,param_1[0x2a]);
    if (uVar4 == 1) {
      uVar8 = 0x17;
    }
    else {
      if ((uVar4 & 0xfffffffd) == 0) {
        if (uVar4 != 0) {
          return;
        }
        goto LAB_1400599c8;
      }
      uVar8 = 1;
    }
    FUN_1400117e0(param_1);
    *(undefined4 *)(param_1 + 3) = uVar8;
  }
  return;
}

