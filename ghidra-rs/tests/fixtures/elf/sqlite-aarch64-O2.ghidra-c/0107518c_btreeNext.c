
ulong btreeNext(byte *param_1)

{
  ushort *puVar1;
  uint uVar2;
  char cVar3;
  byte bVar4;
  ushort uVar5;
  ushort uVar6;
  undefined4 uVar7;
  int iVar8;
  undefined8 uVar9;
  ulong uVar10;
  byte bVar11;
  long *plVar12;
  long lVar13;
  long lVar14;
  code *pcVar15;
  long lVar16;
  undefined8 uVar17;
  long lVar18;
  char *pcVar19;
  int local_64;
  
  bVar11 = *param_1;
  puVar1 = (ushort *)(param_1 + 0x56);
  do {
    do {
      pcVar15 = DAT_011186d8;
      if (bVar11 != 0) {
        if (bVar11 < 3) {
LAB_01075298:
          if (bVar11 == 2) {
LAB_010752bc:
            *param_1 = 0;
            if (0 < *(int *)(param_1 + 4)) {
              return 0;
            }
          }
          else if (bVar11 == 1) {
            return 0x65;
          }
        }
        else {
          local_64 = 0;
          if (bVar11 != 4) {
            *param_1 = 1;
            if ((pcVar15 != (code *)0x0) && (iVar8 = (*pcVar15)(0x19a), iVar8 != 0)) {
              return 10;
            }
            uVar10 = btreeMoveto(param_1,*(undefined8 *)(param_1 + 0x18),
                                 *(undefined8 *)(param_1 + 0x48),0,&local_64);
            if ((int)uVar10 != 0) {
              return uVar10;
            }
            lVar13 = *(long *)(param_1 + 0x18);
            if (lVar13 != 0) {
              if (sqlite3Config != 0) {
                iVar8 = (*DAT_01118580)(lVar13);
                sqlite3Stat = sqlite3Stat - iVar8;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(lVar13);
            }
            param_1[0x18] = 0;
            param_1[0x19] = 0;
            param_1[0x1a] = 0;
            param_1[0x1b] = 0;
            param_1[0x1c] = 0;
            param_1[0x1d] = 0;
            param_1[0x1e] = 0;
            param_1[0x1f] = 0;
            if (local_64 == 0) {
              bVar11 = *param_1;
              if (*(int *)(param_1 + 4) == 0) goto LAB_01075298;
            }
            else {
              bVar11 = *param_1;
              *(int *)(param_1 + 4) = local_64;
            }
            if (bVar11 != 0) goto LAB_01075298;
            *param_1 = 2;
            goto LAB_010752bc;
          }
          if (*(uint *)(param_1 + 4) != 0) {
            return (ulong)*(uint *)(param_1 + 4);
          }
        }
      }
      pcVar19 = *(char **)(param_1 + 0x88);
      uVar5 = *puVar1;
      cVar3 = *pcVar19;
      *puVar1 = uVar5 + 1;
      if ((cVar3 == '\0') ||
         ((DAT_011186d8 != (code *)0x0 && (iVar8 = (*DAT_011186d8)(0x19c), iVar8 != 0)))) {
        uVar7 = 0x1172f;
LAB_01075474:
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar7,&DAT_01004379);
        return 0xb;
      }
      cVar3 = pcVar19[8];
      if ((ushort)(uVar5 + 1) < *(ushort *)(pcVar19 + 0x18)) goto LAB_010754ec;
      if (cVar3 == '\0') {
        bVar11 = param_1[0x54];
        lVar13 = (long)(char)bVar11;
        if (0x12 < lVar13) {
          uVar7 = 0x11454;
          goto LAB_01075474;
        }
        uVar9 = *(undefined8 *)(param_1 + 0x20);
        uVar2 = *(uint *)(*(long *)(pcVar19 + 0x50) + (ulong)(byte)pcVar19[9] + 8);
        bVar4 = param_1[2];
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        param_1[1] = param_1[1] & 0xf9;
        uVar2 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
        *(undefined2 *)(param_1 + lVar13 * 2 + 0x58) = *(undefined2 *)(param_1 + 0x56);
        *(undefined8 *)(param_1 + lVar13 * 8 + 0x90) = *(undefined8 *)(param_1 + 0x88);
        param_1[0x56] = 0;
        param_1[0x57] = 0;
        param_1[0x54] = bVar11 + 1;
        uVar10 = getAndInitPage(uVar9,uVar2 >> 0x10 | uVar2 << 0x10,param_1 + 0x88,param_1,bVar4);
        if ((int)uVar10 != 0) {
          return uVar10;
        }
        goto LAB_010754f8;
      }
      do {
        bVar11 = param_1[0x54];
        if ((long)(char)bVar11 == 0) {
          *param_1 = 1;
          return 0x65;
        }
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        uVar5 = puVar1[(char)bVar11];
        param_1[0x54] = bVar11 - 1;
        *(ushort *)(param_1 + 0x56) = uVar5;
        uVar9 = *(undefined8 *)(param_1 + (long)(char)(bVar11 - 1) * 8 + 0x90);
        lVar13 = *(long *)(*(long *)(param_1 + 0x88) + 0x70);
        param_1[1] = param_1[1] & 0xf9;
        *(undefined8 *)(param_1 + 0x88) = uVar9;
        if ((*(byte *)(lVar13 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar14 = *(long *)(lVar13 + 0x28);
          iVar8 = *(int *)(lVar13 + 0x30);
          uVar9 = *(undefined8 *)(lVar13 + 8);
          lVar16 = *(long *)(lVar14 + 0xc0);
          plVar12 = *(long **)(lVar14 + 0x48);
          lVar18 = *plVar12;
          uVar17 = *(undefined8 *)(lVar14 + 0xa8);
          *(int *)(lVar14 + 0x98) = *(int *)(lVar14 + 0x98) + -1;
          pcVar15 = *(code **)(lVar18 + 0x90);
          *(long *)(lVar14 + 0xa8) = lVar13;
          *(undefined8 *)(lVar13 + 0x20) = uVar17;
          (*pcVar15)(plVar12,lVar16 * (ulong)(iVar8 - 1),uVar9);
        }
        lVar13 = *(long *)(param_1 + 0x88);
        uVar5 = *puVar1;
        uVar6 = *(ushort *)(lVar13 + 0x18);
      } while ((uint)uVar6 <= (uint)uVar5);
      if (*(char *)(lVar13 + 1) == '\0') {
        return 0;
      }
      bVar11 = *param_1;
      param_1[0x46] = 0;
      param_1[0x47] = 0;
      param_1[1] = param_1[1] & 0xf9;
    } while (bVar11 != 0);
    uVar2 = uVar5 + 1;
    *puVar1 = (ushort)uVar2;
    if (uVar2 < uVar6) {
      cVar3 = *(char *)(lVar13 + 8);
LAB_010754ec:
      if (cVar3 != '\0') {
        return 0;
      }
LAB_010754f8:
      uVar10 = moveToLeftmost(param_1);
      return uVar10;
    }
    *puVar1 = uVar5;
  } while( true );
}

