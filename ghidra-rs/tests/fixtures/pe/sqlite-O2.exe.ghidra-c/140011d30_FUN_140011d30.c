
void FUN_140011d30(longlong *param_1,longlong param_2)

{
  ushort uVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  uint uVar7;
  int iVar8;
  longlong lVar9;
  longlong lVar10;
  undefined8 *puVar11;
  longlong lVar12;
  longlong lVar13;
  longlong *plVar14;
  uint uVar15;
  int *piVar16;
  ulonglong uVar17;
  longlong lVar18;
  longlong lVar19;
  longlong lVar20;
  ulonglong uVar21;
  longlong lVar22;
  ulonglong uVar23;
  int iVar24;
  longlong lVar25;
  bool bVar26;
  int local_48;
  uint local_44;
  
  param_1[0x17] = *(longlong *)(param_2 + 0x120);
  *(undefined8 *)(param_2 + 0x120) = 0;
  lVar3 = *param_1;
  uVar1 = *(ushort *)(param_2 + 0x108);
  iVar8 = *(int *)(param_2 + 0x34);
  lVar12 = (longlong)iVar8;
  local_48 = *(int *)(param_2 + 0x80);
  iVar24 = *(int *)(param_2 + 0x38) + iVar8;
  lVar9 = (longlong)((int)param_1[0x13] * 0x18);
  lVar13 = param_1[0x12] + lVar9;
  iVar2 = *(int *)(param_2 + 0x3c);
  FUN_140053900(param_1,&local_48);
  if (*(char *)(param_2 + 0x20) == '\0') {
    uVar7 = 0;
  }
  else {
    uVar7 = (uint)(*(char *)(param_2 + 0x21) != '\0') << 6;
  }
  lVar18 = (longlong)(short)uVar1;
  local_44 = iVar24 + (uint)(0 < iVar24 && lVar12 == 0);
  uVar21 = iVar2 - lVar9 & 0xfffffffffffffff8;
  uVar15 = *(uint *)(param_1 + 0x1a);
  *(uint *)(param_1 + 0x1a) = uVar15 & 0xffffffbf | uVar7;
  if (*(byte *)(param_2 + 0x10b) != 0) {
    if ((int)local_44 < 0xb) {
      local_44 = 10;
    }
    *(uint *)(param_1 + 0x1a) = (uVar15 & 0xffffffb3 | uVar7) + (*(byte *)(param_2 + 0x10b) & 3) * 4
    ;
    bVar26 = *(char *)(param_2 + 0x10b) == '\x02';
    uVar23 = (ulonglong)((uint)bVar26 * 8);
    FUN_140053ac0(param_1,(uint)!bVar26 * 4 + 4);
    piVar16 = (int *)(&DAT_140100308 + (ulonglong)bVar26 * 0x20);
    lVar9 = 0;
    do {
      if (*(char *)(*param_1 + 99) == '\0') {
        FUN_14000d980((longlong *)(param_1[0x14] + lVar9),(undefined8 *)(&DAT_140100308 + *piVar16),
                      -1,'\x01',(undefined *)0x0);
      }
      uVar23 = uVar23 + 1;
      piVar16 = piVar16 + 1;
      lVar9 = lVar9 + 0x38;
    } while (uVar23 < (ulonglong)bVar26 * 4 + 8);
  }
  *(byte *)(param_1 + 0x1a) = *(byte *)(param_1 + 0x1a) & 0xfc;
  lVar10 = (longlong)(int)local_44;
  lVar25 = lVar10 * 0x38;
  uVar23 = uVar21 + lVar10 * -0x38;
  lVar9 = lVar13 + uVar23;
  lVar4 = 0;
  if ((longlong)uVar21 < lVar25) {
    lVar9 = 0;
    uVar23 = uVar21;
    lVar4 = lVar25;
  }
  param_1[0xe] = lVar9;
  lVar22 = lVar18 * 0x38;
  uVar21 = uVar23 + lVar18 * -0x38;
  lVar9 = lVar13 + uVar21;
  lVar5 = 0;
  if ((longlong)uVar23 < lVar22) {
    lVar9 = 0;
    uVar21 = uVar23;
    lVar5 = lVar22;
  }
  param_1[0x11] = lVar9;
  lVar19 = (longlong)local_48;
  lVar20 = lVar19 * 8;
  uVar23 = uVar21 + lVar19 * -8;
  lVar9 = lVar13 + uVar23;
  lVar6 = 0;
  if ((longlong)uVar21 < lVar20) {
    lVar9 = 0;
    uVar23 = uVar21;
    lVar6 = lVar20;
  }
  param_1[0xf] = lVar9;
  uVar17 = lVar12 * 8;
  lVar13 = lVar13 + uVar23 + lVar12 * -8;
  uVar21 = 0;
  if ((longlong)uVar23 < (longlong)uVar17) {
    lVar13 = 0;
    uVar21 = uVar17;
  }
  param_1[0x10] = lVar13;
  uVar21 = uVar21 + lVar6 + lVar5 + lVar4;
  if (uVar21 == 0) {
    if (*(char *)(lVar3 + 99) != '\0') goto LAB_140011fc3;
  }
  else {
    puVar11 = FUN_14001cfd0(lVar3,uVar21);
    param_1[0x20] = (longlong)puVar11;
    if (*(char *)(lVar3 + 99) != '\0') {
LAB_140011fc3:
      *(undefined2 *)(param_1 + 4) = 0;
      param_1[5] = 0;
      goto LAB_1400121de;
    }
    lVar13 = param_1[0xe];
    uVar23 = uVar21;
    if (lVar13 == 0) {
      uVar23 = uVar21 + lVar10 * -0x38;
      if ((longlong)uVar21 < lVar25) {
        lVar13 = 0;
        uVar23 = uVar21;
      }
      else {
        lVar13 = (longlong)puVar11 + uVar23;
      }
    }
    param_1[0xe] = lVar13;
    lVar13 = param_1[0x11];
    uVar21 = uVar23;
    if (lVar13 == 0) {
      uVar21 = uVar23 + lVar18 * -0x38;
      if ((longlong)uVar23 < lVar22) {
        lVar13 = 0;
        uVar21 = uVar23;
      }
      else {
        lVar13 = (longlong)puVar11 + uVar21;
      }
    }
    param_1[0x11] = lVar13;
    lVar13 = param_1[0xf];
    uVar23 = uVar21;
    if (lVar13 == 0) {
      uVar23 = uVar21 + lVar19 * -8;
      if ((longlong)uVar21 < lVar20) {
        lVar13 = 0;
        uVar23 = uVar21;
      }
      else {
        lVar13 = (longlong)puVar11 + uVar23;
      }
    }
    param_1[0xf] = lVar13;
    lVar13 = param_1[0x10];
    if (lVar13 == 0) {
      if ((longlong)uVar23 < (longlong)uVar17) {
        lVar13 = 0;
      }
      else {
        lVar13 = (longlong)puVar11 + uVar23 + lVar12 * -8;
      }
    }
    param_1[0x10] = lVar13;
  }
  *(int *)((longlong)param_1 + 0x2c) = iVar8;
  *(ushort *)(param_1 + 4) = uVar1;
  if (0 < (short)uVar1) {
    uVar7 = (uint)(short)uVar1;
    lVar13 = param_1[0x11];
    if ((uVar1 & 3) != 0) {
      uVar15 = 0;
      do {
        *(longlong *)(lVar13 + 0x28) = lVar3;
        *(undefined2 *)(lVar13 + 8) = 1;
        *(undefined4 *)(lVar13 + 0x20) = 0;
        lVar13 = lVar13 + 0x38;
        uVar15 = uVar15 + 1;
      } while ((uVar7 & 3) != uVar15);
      uVar7 = uVar7 - uVar15;
    }
    if (3 < uVar1) {
      plVar14 = (longlong *)(lVar13 + 0xd0);
      iVar8 = uVar7 + 4;
      do {
        plVar14[-0x15] = lVar3;
        *(undefined2 *)(plVar14 + -0x19) = 1;
        *(undefined4 *)(plVar14 + -0x16) = 0;
        plVar14[-0xe] = lVar3;
        *(undefined2 *)(plVar14 + -0x12) = 1;
        *(undefined4 *)(plVar14 + -0xf) = 0;
        plVar14[-7] = lVar3;
        *(undefined2 *)(plVar14 + -0xb) = 1;
        *(undefined4 *)(plVar14 + -8) = 0;
        *plVar14 = lVar3;
        *(undefined2 *)(plVar14 + -4) = 1;
        *(undefined4 *)(plVar14 + -1) = 0;
        plVar14 = plVar14 + 0x1c;
        iVar8 = iVar8 + -4;
      } while (4 < iVar8);
    }
  }
  *(uint *)(param_1 + 5) = local_44;
  if (0 < (int)local_44) {
    lVar13 = param_1[0xe];
    uVar7 = local_44;
    if ((local_44 & 3) != 0) {
      uVar7 = 0;
      do {
        *(longlong *)(lVar13 + 0x28) = lVar3;
        *(undefined2 *)(lVar13 + 8) = 0x80;
        *(undefined4 *)(lVar13 + 0x20) = 0;
        lVar13 = lVar13 + 0x38;
        uVar7 = uVar7 + 1;
      } while ((local_44 & 3) != uVar7);
      uVar7 = local_44 - uVar7;
    }
    if (3 < local_44) {
      plVar14 = (longlong *)(lVar13 + 0xd0);
      iVar8 = uVar7 + 4;
      do {
        plVar14[-0x15] = lVar3;
        *(undefined2 *)(plVar14 + -0x19) = 0x80;
        *(undefined4 *)(plVar14 + -0x16) = 0;
        plVar14[-0xe] = lVar3;
        *(undefined2 *)(plVar14 + -0x12) = 0x80;
        *(undefined4 *)(plVar14 + -0xf) = 0;
        plVar14[-7] = lVar3;
        *(undefined2 *)(plVar14 + -0xb) = 0x80;
        *(undefined4 *)(plVar14 + -8) = 0;
        *plVar14 = lVar3;
        *(undefined2 *)(plVar14 + -4) = 0x80;
        *(undefined4 *)(plVar14 + -1) = 0;
        plVar14 = plVar14 + 0x1c;
        iVar8 = iVar8 + -4;
      } while (4 < iVar8);
    }
  }
  FUN_1400d1de0((undefined1 (*) [16])param_1[0x10],0,uVar17);
LAB_1400121de:
  *(undefined4 *)((longlong)param_1 + 0x24) = 0x2df20da3;
  *(undefined4 *)(param_1 + 7) = 0;
  *(undefined2 *)((longlong)param_1 + 0xca) = 0xff02;
  param_1[8] = 0;
  param_1[6] = -0xffffffff;
  *(undefined4 *)(param_1 + 9) = 0;
  param_1[0xb] = 0;
  return;
}

