
/* WARNING: Removing unreachable block (ram,0x0043f1a8) */
/* WARNING: Removing unreachable block (ram,0x0043f210) */

longlong __strncpy_chk(longlong param_1,longlong param_2,ulonglong param_3,ulonglong param_4,
                      undefined8 param_5,undefined8 param_6)

{
  code *pcVar1;
  longlong lVar2;
  undefined8 in_o7;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  longlong lVar10;
  undefined1 *puVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  bool bVar14;
  int in_CWP;
  int iVar15;
  
  bVar14 = true;
  uVar3 = 0;
  uVar4 = 0;
  uVar5 = 0;
  uVar6 = 0;
  uVar7 = 0;
  uVar8 = 0;
  uVar9 = 0;
  iVar15 = in_CWP + 1;
  if (param_4 < param_3) {
    pcVar1 = (code *)sw_trap(5);
    lVar10 = param_1;
    lVar2 = param_2;
    uVar12 = param_3;
    (*pcVar1)();
    if (!bVar14) {
      *(longlong *)(iVar15 * 0x80 + 0x8000) = param_1;
      *(longlong *)((iVar15 * 0x10 + 1) * 8 + 0x8000) = param_2;
      *(ulonglong *)((iVar15 * 0x10 + 2) * 8 + 0x8000) = param_3;
      *(ulonglong *)((iVar15 * 0x10 + 3) * 8 + 0x8000) = param_4;
      *(undefined8 *)((iVar15 * 0x10 + 4) * 8 + 0x8000) = param_5;
      *(undefined8 *)((iVar15 * 0x10 + 5) * 8 + 0x8000) = param_6;
      *(BADSPACEBASE **)((iVar15 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
      *(undefined8 *)((iVar15 * 0x10 + 7) * 8 + 0x8000) = in_o7;
      *(undefined8 *)((iVar15 * 0x10 + 8) * 8 + 0x8000) = uVar3;
      *(undefined8 *)((iVar15 * 0x10 + 9) * 8 + 0x8000) = uVar4;
      *(undefined8 *)((iVar15 * 0x10 + 10) * 8 + 0x8000) = uVar5;
      *(undefined8 *)((iVar15 * 0x10 + 0xb) * 8 + 0x8000) = uVar5;
      *(undefined8 *)((iVar15 * 0x10 + 0xc) * 8 + 0x8000) = uVar6;
      *(undefined8 *)((iVar15 * 0x10 + 0xd) * 8 + 0x8000) = uVar7;
      *(undefined8 *)((iVar15 * 0x10 + 0xe) * 8 + 0x8000) = uVar8;
      *(undefined8 *)((iVar15 * 0x10 + 0xf) * 8 + 0x8000) = uVar9;
    }
    uVar13 = 0;
    if (uVar12 == 0) goto LAB_0043f250;
    do {
      if (*(char *)(lVar2 + uVar13) == '\0') goto LAB_0043f250;
      *(char *)(lVar10 + uVar13) = *(char *)(lVar2 + uVar13);
      uVar13 = uVar13 + 1;
    } while (uVar12 != uVar13);
    do {
      pcVar1 = (code *)sw_trap(5);
      (*pcVar1)();
LAB_0043f250:
    } while (uVar13 == uVar12);
    *(undefined1 *)(lVar10 + uVar13) = 0;
    return lVar10;
  }
  uVar12 = 0;
  if (param_3 == 0) {
LAB_0043f1ec:
    if (uVar12 < param_3) {
      lVar10 = param_3 - uVar12;
      puVar11 = (undefined1 *)(param_1 + uVar12);
      do {
        *puVar11 = 0;
        lVar10 = lVar10 + -1;
        puVar11 = puVar11 + 1;
      } while (lVar10 != 0);
    }
  }
  else {
    do {
      if (*(char *)(param_2 + uVar12) == '\0') goto LAB_0043f1ec;
      *(char *)(param_1 + uVar12) = *(char *)(param_2 + uVar12);
      uVar12 = uVar12 + 1;
    } while (param_3 != uVar12);
  }
  return param_1;
}

