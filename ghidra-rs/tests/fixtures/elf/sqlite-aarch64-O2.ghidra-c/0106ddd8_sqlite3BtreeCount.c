
undefined8 sqlite3BtreeCount(long param_1,long param_2,long *param_3)

{
  ushort *puVar1;
  undefined1 *puVar2;
  int iVar3;
  byte bVar4;
  byte bVar5;
  undefined1 uVar6;
  char cVar7;
  undefined8 uVar8;
  long lVar9;
  long *plVar10;
  long lVar11;
  ushort uVar12;
  ulong uVar13;
  code *pcVar14;
  uint uVar15;
  long lVar16;
  undefined8 uVar17;
  long lVar18;
  byte *pbVar19;
  long lVar20;
  
  uVar8 = moveToRoot(param_2);
  if ((int)uVar8 == 0x10) {
    uVar8 = 0;
    *param_3 = 0;
  }
  else if ((int)uVar8 == 0) {
    lVar20 = 0;
    puVar1 = (ushort *)(param_2 + 0x56);
    do {
      if (*(int *)(param_1 + 400) != 0) {
        return 0;
      }
      lVar9 = *(long *)(param_2 + 0x88);
      if (*(char *)(lVar9 + 8) == '\0') {
        uVar13 = (ulong)*(ushort *)(lVar9 + 0x18);
        if (*(char *)(lVar9 + 1) == '\0') {
          lVar20 = lVar20 + uVar13;
        }
      }
      else {
        lVar20 = lVar20 + (ulong)*(ushort *)(lVar9 + 0x18);
        do {
          cVar7 = *(char *)(param_2 + 0x54);
          if ((long)cVar7 == 0) {
            *param_3 = lVar20;
            uVar8 = moveToRoot(param_2);
            return uVar8;
          }
          *(undefined2 *)(param_2 + 0x46) = 0;
          uVar12 = puVar1[cVar7];
          lVar9 = *(long *)(lVar9 + 0x70);
          *(char *)(param_2 + 0x54) = cVar7 + -1;
          *(ushort *)(param_2 + 0x56) = uVar12;
          uVar8 = *(undefined8 *)(param_2 + 0x90 + (long)(char)(cVar7 + -1) * 8);
          *(byte *)(param_2 + 1) = *(byte *)(param_2 + 1) & 0xf9;
          *(undefined8 *)(param_2 + 0x88) = uVar8;
          if ((*(byte *)(lVar9 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease();
          }
          else {
            lVar11 = *(long *)(lVar9 + 0x28);
            iVar3 = *(int *)(lVar9 + 0x30);
            uVar8 = *(undefined8 *)(lVar9 + 8);
            lVar16 = *(long *)(lVar11 + 0xc0);
            plVar10 = *(long **)(lVar11 + 0x48);
            lVar18 = *plVar10;
            uVar17 = *(undefined8 *)(lVar11 + 0xa8);
            *(int *)(lVar11 + 0x98) = *(int *)(lVar11 + 0x98) + -1;
            pcVar14 = *(code **)(lVar18 + 0x90);
            *(long *)(lVar11 + 0xa8) = lVar9;
            *(undefined8 *)(lVar9 + 0x20) = uVar17;
            (*pcVar14)(plVar10,lVar16 * (ulong)(iVar3 - 1),uVar8);
          }
          lVar9 = *(long *)(param_2 + 0x88);
          uVar13 = (ulong)*(ushort *)(lVar9 + 0x18);
        } while (*(ushort *)(lVar9 + 0x18) <= *puVar1);
        *puVar1 = *puVar1 + 1;
      }
      uVar12 = *(ushort *)(param_2 + 0x56);
      cVar7 = *(char *)(param_2 + 0x54);
      if ((uint)uVar12 == (uint)uVar13) {
        if ('\x12' < cVar7) goto LAB_0106e020;
        lVar11 = *(long *)(lVar9 + 0x50) + (ulong)*(byte *)(lVar9 + 9);
        uVar15 = (uint)*(byte *)(lVar11 + 9) << 0x10 | (uint)*(byte *)(lVar11 + 8) << 0x18 |
                 (uint)*(byte *)(lVar11 + 10) << 8;
        pbVar19 = (byte *)(lVar11 + 0xb);
        uVar12 = (ushort)uVar13;
      }
      else {
        if ('\x12' < cVar7) {
LAB_0106e020:
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,&DAT_01004379);
          return 0xb;
        }
        puVar2 = (undefined1 *)(*(long *)(lVar9 + 0x60) + (ulong)uVar12 * 2);
        pbVar19 = (byte *)(*(long *)(lVar9 + 0x50) +
                          (ulong)(CONCAT11(*puVar2,puVar2[1]) & *(ushort *)(lVar9 + 0x1a)));
        uVar15 = (uint)pbVar19[1] << 0x10 | (uint)*pbVar19 << 0x18 | (uint)pbVar19[2] << 8;
        pbVar19 = pbVar19 + 3;
      }
      bVar4 = *pbVar19;
      bVar5 = *(byte *)(param_2 + 1);
      *(long *)(param_2 + 0x90 + (long)cVar7 * 8) = lVar9;
      uVar8 = *(undefined8 *)(param_2 + 0x20);
      uVar6 = *(undefined1 *)(param_2 + 2);
      *(byte *)(param_2 + 1) = bVar5 & 0xf9;
      *(undefined2 *)(param_2 + 0x46) = 0;
      *(ushort *)(param_2 + 0x58 + (long)cVar7 * 2) = uVar12;
      *(undefined2 *)(param_2 + 0x56) = 0;
      *(char *)(param_2 + 0x54) = cVar7 + '\x01';
      uVar8 = getAndInitPage(uVar8,uVar15 | bVar4,param_2 + 0x88,param_2,uVar6);
    } while ((int)uVar8 == 0);
  }
  return uVar8;
}

