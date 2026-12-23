
void FUN_14008a4b0(longlong *param_1,longlong param_2)

{
  int *piVar1;
  longlong *plVar2;
  uint uVar3;
  undefined1 (*pauVar4) [16];
  longlong *plVar5;
  longlong lVar6;
  int iVar7;
  longlong lVar8;
  longlong *local_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  longlong *local_a8;
  code *local_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  int *local_78;
  longlong *local_70;
  int *local_68;
  undefined1 (*local_60) [16];
  
  piVar1 = *(int **)(param_2 + 0x68);
  if (piVar1 == (int *)0x0) {
    return;
  }
  plVar2 = (longlong *)*param_1;
  if ((*(byte *)(*(longlong *)(piVar1 + 8) + 4) & 0x40) == 0) {
    pauVar4 = FUN_14007f610(*plVar2,piVar1);
    if (pauVar4 == (undefined1 (*) [16])0x0) {
      local_60 = (undefined1 (*) [16])0x0;
    }
    else {
      if (*plVar2 == 0) {
        plVar5 = (longlong *)FUN_140002c10(0x18);
      }
      else {
        plVar5 = FUN_14001cfd0(*plVar2,0x18);
      }
      if (plVar5 == (longlong *)0x0) {
        FUN_1400508e0(*plVar2,(int *)pauVar4);
        goto LAB_14008a591;
      }
      *plVar5 = plVar2[0x30];
      plVar2[0x30] = (longlong)plVar5;
      plVar5[1] = (longlong)pauVar4;
      plVar5[2] = (longlong)FUN_1400508e0;
      local_60 = pauVar4;
      if ((int)plVar2[6] == 0) {
        *(longlong *)(*pauVar4 + 8) = plVar2[0x2f];
        plVar2[0x2f] = (longlong)pauVar4;
        iVar7 = *piVar1;
        goto joined_r0x00014008a570;
      }
    }
    iVar7 = *piVar1;
  }
  else {
LAB_14008a591:
    local_60 = (undefined1 (*) [16])0x0;
    iVar7 = *piVar1;
  }
joined_r0x00014008a570:
  if (0 < iVar7) {
    local_68 = piVar1 + 4;
    lVar8 = 0;
    local_78 = piVar1;
    local_70 = param_1;
    do {
      lVar6 = *(longlong *)(local_68 + lVar8 * 0xc + 4);
      local_b8 = 0;
      uStack_b0 = 0;
      local_c8 = 0;
      uStack_c0 = 0;
      local_d8 = 0;
      uStack_d0 = 0;
      local_e0 = plVar2;
      if (local_60 != (undefined1 (*) [16])0x0) {
        FUN_140086490(plVar2,lVar6,&local_e0);
      }
      piVar1 = local_68;
      if (*(char *)(*local_e0 + 99) != '\0') {
        return;
      }
      FUN_14007c190(param_1,lVar6);
      piVar1 = *(int **)(piVar1 + lVar8 * 0xc + 2);
      if (piVar1 != (int *)0x0) {
        local_88 = 0;
        uStack_80 = 0;
        local_98 = 0;
        uStack_90 = 0;
        local_a0 = FUN_14008a290;
        iVar7 = *piVar1;
        local_a8 = plVar2;
        if (0 < iVar7) {
          plVar5 = (longlong *)(piVar1 + 2);
          for (; ((*plVar5 == 0 || (uVar3 = FUN_14007c080((longlong)&local_a8,*plVar5), uVar3 == 0))
                 && (1 < iVar7)); iVar7 = iVar7 + -1) {
            plVar5 = plVar5 + 4;
          }
          iVar7 = *piVar1;
          if (0 < (longlong)iVar7) {
            lVar6 = 0;
            do {
              if (((*(byte *)(piVar1 + lVar6 * 8 + 7) & 3) == 0) &&
                 (plVar5 = (longlong *)plVar2[0x31], plVar5 != (longlong *)0x0)) {
                do {
                  if (*plVar5 == *(longlong *)((longlong)(piVar1 + 2) + (lVar6 * 4 + 1) * 8)) {
                    *plVar5 = 0;
                    break;
                  }
                  plVar5 = (longlong *)plVar5[3];
                } while (plVar5 != (longlong *)0x0);
              }
              lVar6 = lVar6 + 1;
            } while (lVar6 != iVar7);
          }
        }
        param_1 = local_70;
      }
      lVar8 = lVar8 + 1;
    } while (lVar8 < *local_78);
  }
  if ((local_60 != (undefined1 (*) [16])0x0) && ((undefined1 (*) [16])plVar2[0x2f] == local_60)) {
    plVar2[0x2f] = *(longlong *)(*local_60 + 8);
  }
  return;
}

