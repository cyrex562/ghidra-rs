
int pagerOpenWal(long *param_1)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  ____u8 dest;
  int *piVar4;
  code *pcVar5;
  code *pcVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  u8 uVar10;
  long lVar11;
  uint local_64;
  long local_48;
  
  if ((char)param_1[1] == '\0') {
    uVar10 = 0;
  }
  else if ((*(byte *)((long)param_1 + 0x16) < 4) || (*(byte *)((long)param_1 + 0x16) == 5)) {
    if (*(char *)((long)param_1 + 0x11) == '\0') {
      iVar1 = (**(code **)(*(long *)param_1[9] + 0x38))((long *)param_1[9],4);
      if (iVar1 != 0) {
        lVar7 = *(long *)param_1[9];
        if (lVar7 != 0) {
          if (*(char *)((long)param_1 + 0x11) == '\0') {
            (**(code **)(lVar7 + 0x40))((long *)param_1[9],1);
          }
          if (*(char *)((long)param_1 + 0x16) != '\x05') {
            *(undefined1 *)((long)param_1 + 0x16) = 1;
          }
        }
        *(char *)((long)param_1 + 0x17) = (char)param_1[2];
        goto LAB_0105a1b0;
      }
      uVar10 = 0;
      if ((char)param_1[1] != '\0') {
        uVar10 = 2;
      }
    }
    else {
      uVar10 = 2;
    }
    *(undefined1 *)((long)param_1 + 0x16) = 4;
  }
  else {
    uVar10 = 2;
  }
  lVar7 = *param_1;
  plVar8 = (long *)param_1[9];
  lVar9 = param_1[0x25];
  lVar11 = param_1[0x19];
  param_1[0x24] = 0;
  iVar1 = *(int *)(lVar7 + 4);
  dest = (____u8)sqlite3Malloc((long)iVar1 + 0x90);
  if (dest == (____u8)0x0) {
    iVar1 = 7;
    goto LAB_0105a1b0;
  }
  fastMemset(dest,0,(long)iVar1 + 0x90);
  *(long **)(dest + 8) = plVar8;
  *(____u8 *)(dest + 0x10) = dest + 0x90;
  dest[0x3c] = 0xff;
  dest[0x3d] = 0xff;
  dest[0x44] = 1;
  dest[0x45] = 1;
  pcVar6 = *(code **)(lVar7 + 0x28);
  *(long *)dest = lVar7;
  *(long *)(dest + 0x20) = lVar11;
  *(long *)(dest + 0x80) = lVar9;
  dest[0x3f] = uVar10;
  local_64 = 0x80006;
  iVar1 = (*pcVar6)(lVar7,lVar9,dest + 0x90,0x80006,&local_64);
  if (iVar1 == 0) {
    if ((local_64 & 1) != 0) {
      dest[0x42] = 1;
    }
    if (*plVar8 != 0) {
      uVar3 = (**(code **)(*plVar8 + 0x60))(plVar8);
      if ((uVar3 >> 10 & 1) != 0) {
        dest[0x44] = 0;
      }
      if ((uVar3 >> 0xc & 1) != 0) {
        dest[0x45] = 0;
      }
    }
    iVar1 = 0;
    param_1[0x24] = (long)dest;
    goto LAB_0105a1b0;
  }
  uVar10 = dest[0x3f];
  if ((uVar10 == 2) || (dest[0x46] != 0)) {
    iVar2 = *(int *)(dest + 0x28);
    if (0 < iVar2) {
      lVar9 = *(long *)(dest + 0x30);
      lVar7 = 0;
      do {
        lVar11 = *(long *)(lVar9 + lVar7 * 8);
        if (lVar11 != 0) {
          if (sqlite3Config != 0) {
            iVar2 = (*DAT_01118580)(lVar11);
            sqlite3Stat = sqlite3Stat - iVar2;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar11);
          lVar9 = *(long *)(dest + 0x30);
          iVar2 = *(int *)(dest + 0x28);
        }
        *(undefined8 *)(lVar9 + lVar7 * 8) = 0;
        lVar7 = lVar7 + 1;
      } while (lVar7 < iVar2);
      uVar10 = dest[0x3f];
    }
    if (uVar10 != 2) goto LAB_0105a148;
  }
  else {
LAB_0105a148:
    (**(code **)(**(long **)(dest + 8) + 0x80))(*(long **)(dest + 8),0);
  }
  plVar8 = *(long **)(dest + 0x10);
  if (*plVar8 != 0) {
    (**(code **)(*plVar8 + 8))(plVar8);
    *plVar8 = 0;
  }
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(dest);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(dest);
LAB_0105a1b0:
  piVar4 = *(int **)param_1[9];
  if ((piVar4 != (int *)0x0) && (2 < *piVar4)) {
    local_48 = param_1[0x14];
    pcVar5 = *(code **)(piVar4 + 0x14);
    pcVar6 = getPageMMap;
    if (local_48 < 1) {
      pcVar6 = getPageNormal;
    }
    *(bool *)((long)param_1 + 0x1b) = 0 < local_48;
    if ((int)param_1[6] != 0) {
      pcVar6 = getPageError;
    }
    param_1[0x21] = (long)pcVar6;
    (*pcVar5)((undefined8 *)param_1[9],0x12,&local_48);
  }
  return iVar1;
}

