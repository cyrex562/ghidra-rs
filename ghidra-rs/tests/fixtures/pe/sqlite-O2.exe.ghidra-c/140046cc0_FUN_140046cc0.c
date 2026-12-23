
uint FUN_140046cc0(longlong *param_1,undefined1 *param_2,ulonglong param_3)

{
  short *psVar1;
  int *piVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  longlong *plVar6;
  longlong *plVar7;
  undefined1 *puVar8;
  ulonglong uVar9;
  uint uVar10;
  int iVar11;
  ulonglong uVar12;
  uint uVar13;
  undefined8 uVar14;
  uint uVar15;
  uint uVar16;
  longlong *local_58;
  undefined1 *local_50;
  uint local_44;
  
  local_58 = (longlong *)0x0;
  uVar13 = (uint)param_3;
  if ((uVar13 < 2) || (*(uint *)(param_1 + 8) < uVar13)) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x1191a)
    ;
    return 0xb;
  }
  lVar3 = param_1[3];
  if (param_2 == (undefined1 *)0x0) {
    lVar4 = *param_1;
    uVar9 = param_3 & 0xffffffff;
    plVar6 = (longlong *)
             (*DAT_14011cb08)(*(undefined8 *)(*(longlong *)(lVar4 + 0x118) + 0x40),
                              param_3 & 0xffffffff,0);
    if (plVar6 == (longlong *)0x0) {
LAB_140046d9a:
      local_50 = (undefined1 *)0x0;
    }
    else {
      lVar4 = *(longlong *)(lVar4 + 0x118);
      plVar7 = (longlong *)plVar6[1];
      if (*plVar7 == 0) {
        plVar7 = (longlong *)FUN_140026530(lVar4,uVar13,plVar6);
        if (plVar7 == (longlong *)0x0) goto LAB_140046d9a;
      }
      else {
        piVar2 = (int *)(lVar4 + 0x18);
        *piVar2 = *piVar2 + 1;
        *(short *)((longlong)plVar7 + 0x36) = *(short *)((longlong)plVar7 + 0x36) + 1;
      }
      local_50 = (undefined1 *)plVar7[2];
      if (uVar13 != *(uint *)(local_50 + 4)) {
        *(longlong *)(local_50 + 0x50) = plVar7[1];
        *(longlong **)(local_50 + 0x70) = plVar7;
        *(longlong **)(local_50 + 0x48) = param_1;
        *(uint *)(local_50 + 4) = uVar13;
        local_50[9] = 0;
      }
    }
  }
  else {
    lVar4 = *(longlong *)(param_2 + 0x70);
    psVar1 = (short *)(lVar4 + 0x36);
    *psVar1 = *psVar1 + 1;
    piVar2 = (int *)(*(longlong *)(lVar4 + 0x18) + 0x18);
    *piVar2 = *piVar2 + 1;
    uVar9 = param_3;
    local_50 = param_2;
  }
  puVar8 = local_50;
  lVar4 = *(longlong *)(lVar3 + 0x70);
  plVar6 = *(longlong **)(lVar4 + 0x28);
  if (((*(byte *)(lVar4 + 0x34) & 4) == 0) || (*(uint *)(plVar6 + 4) < *(uint *)(lVar4 + 0x30))) {
    uVar13 = *(uint *)(plVar6 + 6);
    if (*(uint *)(plVar6 + 6) == 0) {
      if (*(uint *)(plVar6 + 0x18) < *(uint *)(plVar6 + 0x17)) {
        local_44 = FUN_14002c000(lVar4);
      }
      else {
        local_44 = FUN_14002c390(lVar4,local_50,uVar9,plVar6);
      }
      goto LAB_140046e47;
    }
    goto LAB_140046e5d;
  }
  if ((int)plVar6[0x10] == 0) {
    local_44 = 0;
  }
  else {
    local_44 = FUN_1400225b0(lVar4);
LAB_140046e47:
    uVar9 = uVar9 & 0xffffffff;
    uVar13 = local_44;
    if (local_44 != 0) goto LAB_140046e5d;
  }
  uVar13 = *(uint *)(*(longlong *)(lVar3 + 0x50) + 0x24);
  uVar10 = uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 | uVar13 << 0x18;
  uVar13 = uVar10 + 1;
  uVar13 = uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 | uVar13 * 0x1000000;
  plVar6 = (longlong *)(ulonglong)uVar13;
  *(uint *)(*(longlong *)(lVar3 + 0x50) + 0x24) = uVar13;
  if ((*(byte *)(param_1 + 5) & 4) == 0) {
LAB_140046f43:
    if (*(char *)((longlong)param_1 + 0x21) != '\0') {
      iVar11 = (int)uVar9;
      uVar9 = uVar9 & 0xffffffff;
      plVar6 = (longlong *)0x0;
      FUN_14002f2c0(param_1,iVar11,'\x02',0,&local_44);
      uVar13 = local_44;
      if (local_44 != 0) goto LAB_140046e5d;
    }
    if (uVar10 == 0) {
      uVar10 = 0;
LAB_140047053:
      uVar12 = uVar9;
      if (puVar8 == (undefined1 *)0x0) {
        uVar12 = uVar9 & 0xffffffff;
        plVar6 = (longlong *)0x0;
        uVar13 = FUN_14002b630(param_1,uVar9 & 0xffffffff,(longlong *)&local_50);
        puVar8 = local_50;
        if (uVar13 != 0) goto LAB_140046e5d;
      }
      uVar13 = FUN_14000bb90(*(longlong *)(puVar8 + 0x70),puVar8,uVar12,plVar6);
      if (uVar13 == 0) {
        **(uint **)(puVar8 + 0x50) =
             uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 | uVar10 << 0x18;
        *(undefined4 *)(*(longlong *)(puVar8 + 0x50) + 4) = 0;
        uVar13 = (uint)uVar12;
        *(uint *)(*(longlong *)(lVar3 + 0x50) + 0x20) =
             uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 | uVar13 << 0x18;
        uVar13 = 0;
      }
      else {
      }
    }
    else {
      uVar13 = *(uint *)(*(longlong *)(lVar3 + 0x50) + 0x20);
      uVar10 = uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 | uVar13 << 0x18;
      if (*(uint *)(param_1 + 8) < uVar10) {
        uVar14 = 0x11949;
LAB_140046fc1:
        uVar13 = 0xb;
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      uVar14);
      }
      else {
        uVar12 = uVar9 & 0xffffffff;
        uVar13 = FUN_14002b630(param_1,(ulonglong)uVar10,(longlong *)&local_58);
        plVar6 = local_58;
        if (uVar13 == 0) {
          uVar13 = *(uint *)(local_58[10] + 4);
          uVar16 = uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 |
                   uVar13 << 0x18;
          if ((*(uint *)(param_1 + 7) >> 2) - 2 < uVar16) {
            uVar14 = 0x11954;
            goto LAB_140046fc1;
          }
          uVar15 = (uint)uVar9;
          uVar9 = uVar12;
          if ((*(uint *)(param_1 + 7) >> 2) - 8 <= uVar16) goto LAB_140047053;
          uVar13 = FUN_14000bb90(local_58[0xe],puVar8,uVar12,local_58);
          if (uVar13 == 0) {
            uVar13 = uVar16 + 1;
            *(uint *)(plVar6[10] + 4) =
                 uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 |
                 uVar13 * 0x1000000;
            *(uint *)(plVar6[10] + (ulonglong)(uVar16 * 4 + 8)) =
                 uVar15 >> 0x18 | (uVar15 & 0xff0000) >> 8 | (uVar15 & 0xff00) << 8 | uVar15 << 0x18
            ;
            if ((puVar8 != (undefined1 *)0x0) && ((*(byte *)(param_1 + 5) & 4) == 0)) {
              lVar3 = *(longlong *)(puVar8 + 0x70);
              if ((*(char *)(*(longlong *)(lVar3 + 0x28) + 0x10) == '\0') &&
                 (((*(ushort *)(lVar3 + 0x34) & 2) != 0 &&
                  (*(int *)(*(longlong *)(lVar3 + 0x28) + 0x80) == 0)))) {
                *(ushort *)(lVar3 + 0x34) = *(ushort *)(lVar3 + 0x34) & 0xffeb | 0x10;
              }
            }
            uVar13 = FUN_140047250((longlong)param_1,uVar15);
          }
        }
      }
LAB_140046e5d:
      if (puVar8 == (undefined1 *)0x0) goto LAB_140046eb7;
    }
  }
  else {
    uVar12 = uVar9;
    if (puVar8 == (undefined1 *)0x0) {
      uVar12 = uVar9 & 0xffffffff;
      uVar13 = FUN_14002b630(param_1,uVar9 & 0xffffffff,(longlong *)&local_50);
      puVar8 = local_50;
      if (uVar13 != 0) goto LAB_140046e5d;
    }
    lVar4 = *(longlong *)(puVar8 + 0x70);
    plVar6 = *(longlong **)(lVar4 + 0x28);
    if (((*(byte *)(lVar4 + 0x34) & 4) != 0) && (*(uint *)(lVar4 + 0x30) <= *(uint *)(plVar6 + 4)))
    {
      if ((int)plVar6[0x10] != 0) {
        uVar13 = FUN_1400225b0(lVar4);
        goto LAB_1400470f3;
      }
      local_44 = 0;
LAB_140047188:
      uVar9 = uVar12 & 0xffffffff;
      FUN_1400d1de0(*(undefined1 (**) [16])(puVar8 + 0x50),0,
                    (ulonglong)*(uint *)(*(longlong *)(puVar8 + 0x48) + 0x34));
      goto LAB_140046f43;
    }
    uVar13 = *(uint *)(plVar6 + 6);
    if (uVar13 == 0) {
      if (*(uint *)(plVar6 + 0x18) < *(uint *)(plVar6 + 0x17)) {
        uVar13 = FUN_14002c000(lVar4);
      }
      else {
        uVar13 = FUN_14002c390(lVar4,puVar8,uVar12,plVar6);
      }
LAB_1400470f3:
      local_44 = uVar13;
      if (uVar13 == 0) goto LAB_140047188;
    }
  }
  *puVar8 = 0;
  puVar5 = *(undefined8 **)(puVar8 + 0x70);
  if ((*(byte *)((longlong)puVar5 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(puVar5);
  }
  else {
    lVar3 = puVar5[5];
    *(int *)(lVar3 + 0x98) = *(int *)(lVar3 + 0x98) + -1;
    puVar5[4] = *(undefined8 *)(lVar3 + 0xa8);
    *(undefined8 **)(lVar3 + 0xa8) = puVar5;
    (**(code **)(**(longlong **)(lVar3 + 0x48) + 0x90))
              (*(longlong **)(lVar3 + 0x48),
               (ulonglong)(*(int *)(puVar5 + 6) - 1) * *(longlong *)(lVar3 + 0xc0),puVar5[1]);
  }
LAB_140046eb7:
  if (local_58 != (longlong *)0x0) {
    puVar5 = (undefined8 *)local_58[0xe];
    if ((*(byte *)((longlong)puVar5 + 0x34) & 0x20) == 0) {
      FUN_1400208a0(puVar5);
    }
    else {
      lVar3 = puVar5[5];
      *(int *)(lVar3 + 0x98) = *(int *)(lVar3 + 0x98) + -1;
      puVar5[4] = *(undefined8 *)(lVar3 + 0xa8);
      *(undefined8 **)(lVar3 + 0xa8) = puVar5;
      (**(code **)(**(longlong **)(lVar3 + 0x48) + 0x90))
                (*(longlong **)(lVar3 + 0x48),
                 (ulonglong)(*(int *)(puVar5 + 6) - 1) * *(longlong *)(lVar3 + 0xc0),puVar5[1]);
    }
  }
  return uVar13;
}

