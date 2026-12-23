
void FUN_14008cd90(longlong *param_1,longlong param_2)

{
  longlong *plVar1;
  uint *puVar2;
  undefined8 uVar3;
  longlong lVar4;
  char *pcVar5;
  ushort uVar6;
  longlong *plVar7;
  uint *puVar8;
  longlong lVar9;
  char *pcVar10;
  longlong lVar11;
  ulonglong uVar12;
  code *pcVar13;
  longlong *local_a0;
  undefined8 local_98;
  undefined8 local_88;
  uint *local_68;
  longlong *local_60;
  undefined8 local_58;
  ulonglong local_50;
  longlong local_48;
  
  if ((*(char *)((longlong)param_1 + 0x10b) == '\0') &&
     (*(char *)((longlong)param_1 + 0x1c) == '\0')) {
    local_48 = *param_1;
    plVar1 = (longlong *)param_1[2];
    do {
      lVar9 = param_2;
      param_2 = *(longlong *)(lVar9 + 0x50);
    } while (*(longlong *)(lVar9 + 0x50) != 0);
    puVar2 = *(uint **)(lVar9 + 0x20);
    uVar3 = *(undefined8 *)(lVar9 + 0x28);
    *(undefined1 *)((longlong)param_1 + 0x1c) = 1;
    local_50 = *(ulonglong *)(local_48 + 0x30);
    FUN_140053ac0(plVar1,*puVar2);
    if (0 < (int)*puVar2) {
      puVar8 = puVar2 + 2;
      lVar9 = 0;
      lVar11 = 0;
      local_68 = puVar2;
      local_60 = param_1;
      local_58 = uVar3;
      do {
        pcVar5 = *(char **)puVar8;
        pcVar10 = *(char **)(puVar8 + 2);
        if ((pcVar10 != (char *)0x0) && ((puVar8[5] & 3) == 0)) {
          if (*(char *)(*plVar1 + 99) != '\0') goto LAB_14008ce3f;
          plVar7 = (longlong *)(plVar1[0x14] + lVar9);
          pcVar13 = (code *)0xffffffffffffffff;
          goto LAB_14008ce30;
        }
        if (((local_50 & 0x44) == 0) || (*pcVar5 != -0x5a)) {
          if (pcVar10 == (char *)0x0) {
            pcVar10 = (char *)FUN_140011980();
          }
          else {
            lVar4 = FUN_1400d1d60((longlong)pcVar10);
            pcVar5 = (char *)FUN_14001cfd0(local_48,lVar4 + 1U);
            if (pcVar5 == (char *)0x0) {
              pcVar10 = (char *)0x0;
            }
            else {
              FUN_1400d2d90((undefined8 *)pcVar5,(undefined8 *)pcVar10,lVar4 + 1U);
              pcVar10 = pcVar5;
            }
          }
          if (*(char *)(*plVar1 + 99) == '\0') {
            plVar7 = (longlong *)(plVar1[0x14] + lVar9);
            pcVar13 = FUN_14000e210;
            goto LAB_14008ce30;
          }
        }
        else {
          uVar6 = *(ushort *)(pcVar5 + 0x30);
          if ((short)uVar6 < 0) {
            uVar6 = *(ushort *)(*(longlong *)(pcVar5 + 0x40) + 0x34);
            pcVar10 = "rowid";
            if (-1 < (short)uVar6) goto LAB_14008ce9a;
          }
          else {
LAB_14008ce9a:
            pcVar10 = *(char **)(*(longlong *)(*(longlong *)(pcVar5 + 0x40) + 8) +
                                (ulonglong)uVar6 * 0x18);
          }
          if ((local_50 & 4) == 0) {
            if (*(char *)(*plVar1 + 99) == '\0') {
              plVar7 = (longlong *)(plVar1[0x14] + lVar9);
              pcVar13 = (code *)0xffffffffffffffff;
LAB_14008ce30:
              FUN_14000d980(plVar7,(undefined8 *)pcVar10,-1,'\x01',pcVar13);
            }
          }
          else {
            pcVar10 = (char *)FUN_140011980();
            if (*(char *)(*plVar1 + 99) == '\0') {
              plVar7 = (longlong *)(plVar1[0x14] + lVar9);
              pcVar13 = FUN_14000e210;
              goto LAB_14008ce30;
            }
          }
        }
LAB_14008ce3f:
        puVar2 = local_68;
        lVar11 = lVar11 + 1;
        uVar12 = (ulonglong)(int)*local_68;
        puVar8 = puVar8 + 8;
        lVar9 = lVar9 + 0x38;
      } while (lVar11 < (longlong)uVar12);
      plVar1 = (longlong *)local_60[2];
      local_98 = local_58;
      local_a0 = local_60;
      local_88 = 0;
      if (0 < (int)*local_68) {
        puVar8 = local_68 + 2;
        lVar11 = 0;
        lVar9 = 0;
        do {
          pcVar5 = FUN_140089930(&local_a0,*(char **)puVar8);
          if (*(char *)(*plVar1 + 99) == '\0') {
            FUN_14000d980((longlong *)
                          ((ulonglong)*(ushort *)(plVar1 + 0x19) * 0x38 + plVar1[0x14] + lVar11),
                          (undefined8 *)pcVar5,-1,'\x01',(undefined *)0xffffffffffffffff);
            uVar12 = (ulonglong)*puVar2;
          }
          lVar9 = lVar9 + 1;
          lVar11 = lVar11 + 0x38;
          puVar8 = puVar8 + 8;
        } while (lVar9 < (int)uVar12);
      }
    }
  }
  return;
}

