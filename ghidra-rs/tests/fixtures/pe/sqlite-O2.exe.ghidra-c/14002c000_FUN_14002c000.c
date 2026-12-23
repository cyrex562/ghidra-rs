
uint FUN_14002c000(longlong param_1)

{
  int *piVar1;
  ushort uVar2;
  longlong lVar3;
  longlong lVar4;
  bool bVar5;
  int iVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong *plVar9;
  longlong *plVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  longlong **pplVar14;
  uint uVar15;
  uint *puVar16;
  uint uVar17;
  int iVar18;
  longlong *local_50;
  longlong local_48;
  
  lVar3 = *(longlong *)(param_1 + 0x28);
  uVar8 = *(ulonglong *)(lVar3 + 0xc0);
  if (uVar8 >> 0x20 == 0) {
    iVar12 = (int)((ulonglong)*(uint *)(lVar3 + 0xb8) / (uVar8 & 0xffffffff));
  }
  else {
    iVar12 = SUB164(ZEXT416(*(uint *)(lVar3 + 0xb8)) / SEXT816((longlong)uVar8),0);
  }
  *(byte *)(lVar3 + 0x19) = *(byte *)(lVar3 + 0x19) | 4;
  uVar17 = *(uint *)(param_1 + 0x30);
  uVar15 = -iVar12 & uVar17 - 1;
  uVar11 = *(uint *)(lVar3 + 0x20);
  if (uVar11 < uVar17) {
    iVar18 = uVar17 - uVar15;
  }
  else {
    iVar18 = uVar11 - uVar15;
    if (uVar15 + iVar12 <= uVar11) {
      iVar18 = iVar12;
    }
  }
  if (0 < iVar18) {
    iVar13 = uVar15 + 1;
    iVar12 = 0;
    bVar5 = false;
    local_48 = param_1;
LAB_14002c090:
    uVar17 = iVar12 + iVar13;
    if (((uVar17 != *(uint *)(param_1 + 0x30)) &&
        (puVar16 = *(uint **)(lVar3 + 0x40), puVar16 != (uint *)0x0)) &&
       (uVar11 = iVar12 + uVar15, uVar11 < *puVar16)) {
      do {
        uVar7 = puVar16[2];
        if (uVar7 == 0) {
          if (*puVar16 < 0xf81) {
            if ((*(byte *)((longlong)puVar16 + (ulonglong)(uVar11 >> 3) + 0x10) >> (uVar11 & 7) & 1)
                != 0) goto LAB_14002c1df;
          }
          else {
            uVar8 = (ulonglong)(uVar11 % 0x7c);
            uVar7 = puVar16[uVar8 + 4];
            if (uVar7 != 0) {
              goto LAB_14002c250;
            }
          }
          break;
        }
        uVar8 = (ulonglong)uVar11;
        uVar11 = uVar11 % uVar7;
        puVar16 = *(uint **)(puVar16 + (uVar8 / uVar7) * 2 + 4);
      } while (puVar16 != (uint *)0x0);
    }
    goto LAB_14002c0d0;
  }
  uVar11 = 0;
  goto LAB_14002c36f;
  while( true ) {
    uVar7 = (int)uVar8 + 1;
    uVar8 = (ulonglong)uVar7;
    if (uVar7 == 0x7c) {
      uVar8 = 0;
    }
    uVar7 = puVar16[uVar8 + 4];
    if (uVar7 == 0) break;
LAB_14002c250:
    if (uVar7 == uVar11 + 1) goto LAB_14002c1df;
  }
LAB_14002c0d0:
  uVar8 = *(ulonglong *)(lVar3 + 0xc0);
  if (((longlong)(int)DAT_14011ca20 | uVar8) >> 0x20 == 0) {
    iVar6 = (int)((ulonglong)DAT_14011ca20 / (uVar8 & 0xffffffff));
  }
  else {
    iVar6 = (int)((longlong)(int)DAT_14011ca20 / (longlong)uVar8);
  }
  uVar11 = 0;
  if (uVar17 == iVar6 + 1U) goto LAB_14002c1a5;
  uVar8 = (ulonglong)uVar17;
  pplVar14 = &local_50;
  plVar9 = (longlong *)0x0;
  uVar11 = (**(code **)(lVar3 + 0x108))(lVar3);
  if (uVar11 != 0) goto LAB_14002c36f;
  uVar11 = FUN_14002c390((longlong)local_50,uVar8,pplVar14,plVar9);
LAB_14002c13f:
  if ((*(ushort *)((longlong)local_50 + 0x34) & 8) != 0) {
    bVar5 = true;
  }
  if ((*(ushort *)((longlong)local_50 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(local_50);
  }
  else {
    lVar4 = local_50[5];
    *(int *)(lVar4 + 0x98) = *(int *)(lVar4 + 0x98) + -1;
    local_50[4] = *(longlong *)(lVar4 + 0xa8);
    *(longlong **)(lVar4 + 0xa8) = local_50;
    (**(code **)(**(longlong **)(lVar4 + 0x48) + 0x90))
              (*(longlong **)(lVar4 + 0x48),
               (ulonglong)((int)local_50[6] - 1) * *(longlong *)(lVar4 + 0xc0),local_50[1]);
  }
LAB_14002c1a1:
  param_1 = local_48;
LAB_14002c1a5:
  iVar12 = iVar12 + 1;
  if ((iVar18 <= iVar12) || (uVar11 != 0)) goto LAB_14002c297;
  goto LAB_14002c090;
LAB_14002c1df:
  uVar11 = 0;
  plVar9 = (longlong *)
           (*DAT_14011cb08)(*(undefined8 *)(*(longlong *)(lVar3 + 0x118) + 0x40),uVar17,0);
  if (plVar9 != (longlong *)0x0) {
    plVar10 = (longlong *)plVar9[1];
    if (*plVar10 == 0) {
      local_50 = (longlong *)FUN_140026530(*(longlong *)(lVar3 + 0x118),uVar17,plVar9);
      if (local_50 == (longlong *)0x0) goto LAB_14002c1a1;
    }
    else {
      piVar1 = (int *)(*(longlong *)(lVar3 + 0x118) + 0x18);
      *piVar1 = *piVar1 + 1;
      *(short *)((longlong)plVar10 + 0x36) = *(short *)((longlong)plVar10 + 0x36) + 1;
      local_50 = plVar10;
    }
    goto LAB_14002c13f;
  }
  goto LAB_14002c1a1;
LAB_14002c297:
  if ((uVar11 == 0) && (bVar5)) {
    do {
      plVar9 = (longlong *)
               (*DAT_14011cb08)(*(undefined8 *)(*(longlong *)(lVar3 + 0x118) + 0x40),iVar13,0);
      if (plVar9 != (longlong *)0x0) {
        plVar10 = (longlong *)plVar9[1];
        if (*plVar10 == 0) {
          plVar10 = (longlong *)FUN_140026530(*(longlong *)(lVar3 + 0x118),iVar13,plVar9);
          if (plVar10 == (longlong *)0x0) goto LAB_14002c2b5;
        }
        else {
          piVar1 = (int *)(*(longlong *)(lVar3 + 0x118) + 0x18);
          *piVar1 = *piVar1 + 1;
          *(short *)((longlong)plVar10 + 0x36) = *(short *)((longlong)plVar10 + 0x36) + 1;
        }
        uVar2 = *(ushort *)((longlong)plVar10 + 0x34);
        *(ushort *)((longlong)plVar10 + 0x34) = uVar2 | 8;
        if ((uVar2 & 0x20) == 0) {
          FUN_1400208a0(plVar10);
        }
        else {
          lVar4 = plVar10[5];
          *(int *)(lVar4 + 0x98) = *(int *)(lVar4 + 0x98) + -1;
          plVar10[4] = *(longlong *)(lVar4 + 0xa8);
          *(longlong **)(lVar4 + 0xa8) = plVar10;
          (**(code **)(**(longlong **)(lVar4 + 0x48) + 0x90))
                    (*(longlong **)(lVar4 + 0x48),
                     (ulonglong)((int)plVar10[6] - 1) * *(longlong *)(lVar4 + 0xc0));
        }
      }
LAB_14002c2b5:
      iVar13 = iVar13 + 1;
      iVar18 = iVar18 + -1;
    } while (iVar18 != 0);
  }
LAB_14002c36f:
  *(byte *)(lVar3 + 0x19) = *(byte *)(lVar3 + 0x19) & 0xfb;
  return uVar11;
}

