
ulong moveToRoot(byte *param_1)

{
  undefined4 uVar1;
  uint uVar2;
  byte bVar3;
  short sVar4;
  byte bVar5;
  int iVar6;
  long lVar7;
  ulong uVar8;
  undefined8 uVar9;
  char *pcVar10;
  long *plVar11;
  long lVar12;
  code *pcVar13;
  long lVar14;
  undefined8 uVar15;
  long lVar16;
  
  if ((char)param_1[0x54] < '\0') {
    iVar6 = *(int *)(param_1 + 0x50);
    if (iVar6 != 0) {
      if (2 < *param_1) {
        if (*param_1 == 4) {
          return (ulong)*(uint *)(param_1 + 4);
        }
        lVar7 = *(long *)(param_1 + 0x18);
        if (lVar7 != 0) {
          if (sqlite3Config != 0) {
            iVar6 = (*DAT_01118580)(lVar7);
            sqlite3Stat = sqlite3Stat - iVar6;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar7);
          iVar6 = *(int *)(param_1 + 0x50);
        }
        param_1[0x18] = 0;
        param_1[0x19] = 0;
        param_1[0x1a] = 0;
        param_1[0x1b] = 0;
        param_1[0x1c] = 0;
        param_1[0x1d] = 0;
        param_1[0x1e] = 0;
        param_1[0x1f] = 0;
        *param_1 = 1;
      }
      uVar8 = getAndInitPage(*(undefined8 *)(*(long *)(param_1 + 8) + 8),iVar6,param_1 + 0x88,0,
                             param_1[2]);
      if ((int)uVar8 != 0) {
        *param_1 = 1;
        return uVar8;
      }
      pcVar10 = *(char **)(param_1 + 0x88);
      param_1[0x54] = 0;
      param_1[0x55] = pcVar10[1];
      goto LAB_01073e48;
    }
LAB_01073d44:
    uVar8 = 0x10;
    *param_1 = 1;
  }
  else {
    pcVar10 = *(char **)(param_1 + 0x88);
    if (param_1[0x54] == 0) {
LAB_01073e48:
      if ((*pcVar10 != '\0') && ((bool)pcVar10[1] == (*(long *)(param_1 + 0x80) == 0)))
      goto LAB_01073d14;
      uVar1 = 0x114de;
    }
    else {
      lVar7 = *(long *)(pcVar10 + 0x70);
      if ((*(ushort *)(lVar7 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar12 = *(long *)(lVar7 + 0x28);
        iVar6 = *(int *)(lVar7 + 0x30);
        uVar9 = *(undefined8 *)(lVar7 + 8);
        lVar14 = *(long *)(lVar12 + 0xc0);
        plVar11 = *(long **)(lVar12 + 0x48);
        lVar16 = *plVar11;
        uVar15 = *(undefined8 *)(lVar12 + 0xa8);
        *(int *)(lVar12 + 0x98) = *(int *)(lVar12 + 0x98) + -1;
        pcVar13 = *(code **)(lVar16 + 0x90);
        *(long *)(lVar12 + 0xa8) = lVar7;
        *(undefined8 *)(lVar7 + 0x20) = uVar15;
        (*pcVar13)(plVar11,lVar14 * (ulong)(iVar6 - 1),uVar9);
      }
      bVar3 = param_1[0x54];
      bVar5 = bVar3 - 1;
      param_1[0x54] = bVar5;
      while (bVar3 != 1) {
        lVar7 = *(long *)(*(long *)(param_1 + (long)(char)bVar5 * 8 + 0x90) + 0x70);
        if ((*(ushort *)(lVar7 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar12 = *(long *)(lVar7 + 0x28);
          iVar6 = *(int *)(lVar7 + 0x30);
          uVar9 = *(undefined8 *)(lVar7 + 8);
          lVar14 = *(long *)(lVar12 + 0xc0);
          plVar11 = *(long **)(lVar12 + 0x48);
          lVar16 = *plVar11;
          uVar15 = *(undefined8 *)(lVar12 + 0xa8);
          *(int *)(lVar12 + 0x98) = *(int *)(lVar12 + 0x98) + -1;
          pcVar13 = *(code **)(lVar16 + 0x90);
          *(long *)(lVar12 + 0xa8) = lVar7;
          *(undefined8 *)(lVar7 + 0x20) = uVar15;
          (*pcVar13)(plVar11,lVar14 * (ulong)(iVar6 - 1),uVar9);
        }
        bVar3 = param_1[0x54];
        bVar5 = bVar3 - 1;
        param_1[0x54] = bVar5;
      }
      pcVar10 = *(char **)(param_1 + 0x90);
      *(char **)(param_1 + 0x88) = pcVar10;
LAB_01073d14:
      bVar3 = param_1[1];
      sVar4 = *(short *)(pcVar10 + 0x18);
      param_1[0x56] = 0;
      param_1[0x57] = 0;
      param_1[0x46] = 0;
      param_1[0x47] = 0;
      param_1[1] = bVar3 & 0xf1;
      if (sVar4 != 0) {
        *param_1 = 0;
        return 0;
      }
      if (pcVar10[8] != '\0') goto LAB_01073d44;
      if (*(int *)(pcVar10 + 4) == 1) {
        uVar2 = *(uint *)(*(long *)(pcVar10 + 0x50) + (ulong)(byte)pcVar10[9] + 8);
        *param_1 = 0;
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        param_1[1] = bVar3 & 0xf1;
        uVar2 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
        *(char **)(param_1 + 0x90) = pcVar10;
        param_1[0x54] = 1;
        param_1[0x56] = 0;
        param_1[0x57] = 0;
        param_1[0x58] = 0;
        param_1[0x59] = 0;
        uVar8 = getAndInitPage(*(undefined8 *)(param_1 + 0x20),uVar2 >> 0x10 | uVar2 << 0x10,
                               param_1 + 0x88,param_1,param_1[2]);
        return uVar8;
      }
      uVar1 = 0x114eb;
    }
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar1,&DAT_01004379);
    uVar8 = 0xb;
  }
  return uVar8;
}

