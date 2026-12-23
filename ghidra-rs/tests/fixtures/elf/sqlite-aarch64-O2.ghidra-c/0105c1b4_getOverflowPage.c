
int getOverflowPage(long *param_1,uint param_2,long *param_3,uint *param_4)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  undefined8 uVar8;
  undefined4 uVar9;
  long lVar10;
  long *plVar11;
  uint *puVar12;
  long lVar13;
  undefined1 uVar14;
  code *pcVar15;
  long lVar16;
  undefined8 uVar17;
  long lVar18;
  uint uVar19;
  char local_48 [4];
  uint local_44;
  long local_28;
  
  if (*(char *)((long)param_1 + 0x21) == '\0') {
LAB_0105c274:
    uVar9 = 2;
    if (param_3 != (long *)0x0) {
      uVar9 = 0;
    }
    iVar7 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_28,uVar9);
    if (iVar7 == 0) {
      lVar10 = *(long *)(local_28 + 0x10);
      if (param_2 == *(uint *)(lVar10 + 4)) {
        puVar12 = *(uint **)(lVar10 + 0x50);
      }
      else {
        puVar12 = *(uint **)(local_28 + 8);
        *(long *)(lVar10 + 0x70) = local_28;
        *(uint *)(lVar10 + 4) = param_2;
        uVar14 = 100;
        if (param_2 != 1) {
          uVar14 = 0;
        }
        *(long **)(lVar10 + 0x48) = param_1;
        *(uint **)(lVar10 + 0x50) = puVar12;
        *(undefined1 *)(lVar10 + 9) = uVar14;
      }
      iVar7 = 0;
      uVar1 = (*puVar12 & 0xff00ff00) >> 8 | (*puVar12 & 0xff00ff) << 8;
      uVar19 = uVar1 >> 0x10 | uVar1 << 0x10;
      goto LAB_0105c330;
    }
  }
  else {
    uVar4 = 0;
    uVar1 = param_2;
    if (*(uint *)((long)param_1 + 0x34) != 0) {
      uVar4 = sqlite3PendingByte / *(uint *)((long)param_1 + 0x34);
    }
LAB_0105c204:
    do {
      uVar19 = uVar1;
      uVar1 = uVar19 + 1;
      if (uVar1 < 2) {
        if (uVar1 == 0) goto LAB_0105c204;
      }
      else {
        uVar5 = 0;
        if (*(uint *)((long)param_1 + 0x34) != 0) {
          uVar5 = sqlite3PendingByte / *(uint *)((long)param_1 + 0x34);
        }
        uVar2 = *(uint *)(param_1 + 7) / 5 + 1;
        uVar6 = 0;
        if (uVar2 != 0) {
          uVar6 = (uVar19 - 1) / uVar2;
        }
        iVar7 = 2;
        if (uVar6 * uVar2 + 1 == uVar5) {
          iVar7 = 3;
        }
        if (uVar1 == iVar7 + uVar6 * uVar2) goto LAB_0105c204;
      }
    } while (uVar19 == uVar4);
    uVar19 = uVar19 + 1;
    if (*(uint *)(param_1 + 8) < uVar19) goto LAB_0105c274;
    iVar7 = ptrmapGet(param_1,uVar19,local_48,&local_44);
    if ((iVar7 == 0) && (local_48[0] == '\x04')) {
      if (local_44 == param_2) {
        lVar10 = 0;
        iVar7 = 0x65;
        goto LAB_0105c330;
      }
      goto LAB_0105c274;
    }
    if (iVar7 == 0) goto LAB_0105c274;
  }
  lVar10 = 0;
  uVar19 = 0;
LAB_0105c330:
  *param_4 = uVar19;
  if (param_3 == (long *)0x0) {
    if (lVar10 != 0) {
      lVar10 = *(long *)(lVar10 + 0x70);
      if ((*(ushort *)(lVar10 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar13 = *(long *)(lVar10 + 0x28);
        iVar3 = *(int *)(lVar10 + 0x30);
        uVar8 = *(undefined8 *)(lVar10 + 8);
        lVar16 = *(long *)(lVar13 + 0xc0);
        plVar11 = *(long **)(lVar13 + 0x48);
        lVar18 = *plVar11;
        uVar17 = *(undefined8 *)(lVar13 + 0xa8);
        *(int *)(lVar13 + 0x98) = *(int *)(lVar13 + 0x98) + -1;
        pcVar15 = *(code **)(lVar18 + 0x90);
        *(long *)(lVar13 + 0xa8) = lVar10;
        *(undefined8 *)(lVar10 + 0x20) = uVar17;
        (*pcVar15)(plVar11,lVar16 * (ulong)(iVar3 - 1),uVar8);
      }
    }
  }
  else {
    *param_3 = lVar10;
  }
  iVar3 = 0;
  if (iVar7 != 0x65) {
    iVar3 = iVar7;
  }
  return iVar3;
}

