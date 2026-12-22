
void substrFunc(long *param_1,int param_2,long *param_3)

{
  byte *pbVar1;
  char cVar2;
  byte bVar3;
  ushort uVar4;
  long lVar5;
  byte bVar6;
  int iVar7;
  int iVar8;
  byte *pbVar9;
  byte bVar10;
  undefined8 uVar11;
  byte *pbVar12;
  byte *pbVar13;
  ulong uVar14;
  ulong uVar15;
  ulong uVar16;
  ulong uVar17;
  ulong uVar18;
  bool bVar19;
  
  if ((aType_70[*(ushort *)(param_3[1] + 8) & 0x3f] == '\x05') ||
     ((param_2 == 3 && (aType_70[*(ushort *)(param_3[2] + 8) & 0x3f] == '\x05')))) {
    return;
  }
  lVar5 = *param_3;
  uVar4 = *(ushort *)(lVar5 + 8);
  cVar2 = aType_70[uVar4 & 0x3f];
  iVar7 = sqlite3VdbeIntValue(param_3[1]);
  uVar17 = (ulong)iVar7;
  if (cVar2 == '\x04') {
    iVar7 = sqlite3ValueBytes(lVar5,1);
    pbVar9 = (byte *)sqlite3_value_blob(*param_3);
    if (pbVar9 == (byte *)0x0) {
      return;
    }
    if (param_2 == 3) {
      iVar8 = sqlite3VdbeIntValue(param_3[2],pbVar9);
      uVar14 = (ulong)iVar8;
      if (-1 < (long)uVar14) {
        if ((long)uVar17 < 0) goto LAB_0044413f;
        if (uVar17 != 0) goto LAB_00444084;
        uVar15 = (uVar14 - 1) + (ulong)(uVar14 == 0);
        uVar14 = uVar15;
        goto LAB_00443e9f;
      }
      uVar15 = -uVar14;
      bVar19 = uVar17 == 0;
      if ((long)uVar17 < 0) {
LAB_00444250:
        uVar17 = (long)iVar7 + uVar17;
        if ((long)uVar17 < 0) {
LAB_00444258:
          uVar15 = 0;
          if (-1 < (long)(uVar17 - uVar14)) {
            uVar15 = uVar17 - uVar14;
          }
          uVar17 = 0;
        }
      }
      else {
        uVar17 = uVar17 - 1;
        if (bVar19) {
          uVar17 = 0;
          uVar15 = ~uVar14;
        }
      }
      uVar14 = uVar15;
      uVar18 = uVar17 - uVar14;
      if ((long)uVar18 < 0) {
        if (cVar2 != '\x04') goto LAB_00444226;
        uVar16 = (ulong)iVar7;
        uVar14 = uVar17;
        if ((long)uVar16 < (long)uVar17) goto LAB_00444040;
      }
      else {
        if (cVar2 != '\x04') goto LAB_00443d0e;
        uVar16 = (ulong)iVar7;
        pbVar9 = pbVar9 + uVar18;
        if ((long)uVar16 < (long)uVar17) goto LAB_00443eab;
      }
    }
    else {
      uVar14 = (ulong)*(int *)(*(long *)(*param_1 + 0x28) + 0x88);
      if ((long)uVar17 < 0) {
        uVar16 = (ulong)iVar7;
        uVar17 = uVar17 + uVar16;
        if (-1 < (long)uVar17) goto LAB_00443e98;
        uVar14 = uVar14 + uVar17;
        if ((long)uVar14 < 0) {
          uVar14 = 0;
        }
        if ((long)uVar14 <= (long)uVar16) goto LAB_00444049;
LAB_00444040:
        uVar14 = 0;
        if (-1 < (long)uVar16) {
          uVar14 = uVar16;
        }
      }
      else {
        if (uVar17 == 0) {
          if ((long)uVar14 < 1) {
            uVar15 = uVar14;
            goto LAB_00443e9f;
          }
          uVar14 = uVar14 - 1;
          uVar16 = (ulong)iVar7;
          if ((long)uVar16 < (long)uVar14) goto LAB_00444040;
          goto LAB_00444049;
        }
        uVar17 = uVar17 - 1;
LAB_00443e98:
        pbVar9 = pbVar9 + uVar17;
        uVar15 = uVar14 + uVar17;
LAB_00443e9f:
        uVar16 = (ulong)iVar7;
        uVar18 = uVar17;
        if ((long)uVar16 < (long)uVar15) goto LAB_00443eab;
        if (0x7fffffff < uVar14) goto LAB_00443e10;
      }
    }
LAB_00444049:
    uVar11 = 0;
    uVar14 = uVar14 & 0xffffffff;
  }
  else {
    if (((~uVar4 & 0x202) == 0) && (*(char *)(lVar5 + 10) == '\x01')) {
      pbVar9 = *(byte **)(lVar5 + 0x10);
    }
    else {
      if ((uVar4 & 1) != 0) {
        return;
      }
      pbVar9 = (byte *)valueToText(lVar5,1);
    }
    if (pbVar9 == (byte *)0x0) {
      return;
    }
    if ((long)uVar17 < 0) {
      bVar6 = *pbVar9;
      if (bVar6 == 0) {
        if (param_2 == 3) {
          iVar7 = sqlite3VdbeIntValue(param_3[2]);
          uVar14 = (ulong)iVar7;
          if ((long)uVar14 < 0) {
            iVar7 = 0;
            goto LAB_00444258;
          }
          uVar14 = uVar17 + uVar14;
          if ((long)uVar14 < 0) {
            uVar14 = 0;
          }
LAB_004440d2:
          bVar6 = *pbVar9;
        }
        else {
          uVar14 = (long)*(int *)(*(long *)(*param_1 + 0x28) + 0x88) + uVar17;
          if ((long)uVar14 < 0) {
            uVar14 = 0;
          }
        }
      }
      else {
        pbVar12 = pbVar9;
        iVar8 = 0;
        bVar10 = bVar6;
        do {
          while( true ) {
            iVar7 = iVar8;
            pbVar13 = pbVar12 + 1;
            bVar3 = pbVar12[1];
            if ((bVar10 < 0xc0) || ((bVar3 & 0xc0) != 0x80)) break;
            do {
              bVar10 = pbVar13[1];
              pbVar13 = pbVar13 + 1;
            } while ((bVar10 & 0xc0) == 0x80);
            pbVar12 = pbVar13;
            iVar8 = iVar7 + 1;
            if (bVar10 == 0) goto LAB_00443f7b;
          }
          pbVar12 = pbVar13;
          iVar8 = iVar7 + 1;
          bVar10 = bVar3;
        } while (bVar3 != 0);
LAB_00443f7b:
        iVar7 = iVar7 + 1;
        if (param_2 == 3) {
          iVar8 = sqlite3VdbeIntValue(param_3[2]);
          uVar14 = (ulong)iVar8;
          if ((long)uVar14 < 0) {
            uVar15 = -uVar14;
            goto LAB_00444250;
          }
LAB_0044413f:
          uVar16 = (ulong)iVar7;
          uVar18 = uVar17 + uVar16;
          if ((long)uVar18 < 0) {
            uVar14 = uVar14 + uVar18;
            if ((long)uVar14 < 0) {
              uVar14 = 0;
            }
            if (cVar2 != '\x04') goto LAB_004440d2;
            if ((long)uVar16 < (long)uVar14) goto LAB_00444040;
          }
          else {
            if (cVar2 != '\x04') goto LAB_00443d0e;
            pbVar9 = pbVar9 + uVar18;
            if ((long)uVar16 < (long)(uVar18 + uVar14)) goto LAB_00443eab;
          }
          goto LAB_00444049;
        }
        uVar14 = (ulong)*(int *)(*(long *)(*param_1 + 0x28) + 0x88);
        uVar18 = uVar17 + (long)iVar7;
        if (-1 < (long)uVar18) goto LAB_00443d0e;
        uVar14 = uVar14 + uVar18;
        if ((long)uVar14 < 0) {
          uVar14 = 0;
        }
      }
      bVar19 = bVar6 != 0;
      uVar17 = uVar14;
    }
    else if (param_2 == 3) {
      iVar7 = sqlite3VdbeIntValue(param_3[2]);
      uVar14 = (ulong)iVar7;
      if (-1 < (long)uVar14) {
        if (uVar17 == 0) {
          bVar6 = *pbVar9;
          uVar17 = (uVar14 - 1) + (ulong)(uVar14 == 0);
          bVar19 = bVar6 != 0;
          goto LAB_00443d80;
        }
        iVar7 = 0;
LAB_00444084:
        uVar18 = uVar17 - 1;
        if (cVar2 != '\x04') goto LAB_00443d0e;
        uVar16 = (ulong)iVar7;
        pbVar9 = pbVar9 + uVar18;
        if ((long)(uVar18 + uVar14) <= (long)uVar16) goto LAB_00444049;
LAB_00443eab:
        uVar16 = uVar16 - uVar18;
        goto LAB_00444040;
      }
      if (uVar17 == 0) {
        if (uVar14 != 0xffffffffffffffff) {
          uVar17 = 0;
          goto LAB_00444226;
        }
        uVar14 = 0;
        uVar18 = 0;
      }
      else {
        uVar17 = uVar17 - 1;
        uVar18 = uVar14 + uVar17;
        if ((long)uVar18 < 0) {
LAB_00444226:
          bVar6 = *pbVar9;
          bVar19 = bVar6 != 0;
          goto LAB_00443d80;
        }
        uVar14 = -uVar14;
      }
LAB_00443d0e:
      bVar6 = *pbVar9;
      while( true ) {
        bVar19 = bVar6 != 0;
        pbVar12 = pbVar9;
        uVar17 = uVar14;
        if (uVar18 == 0) break;
        while( true ) {
          pbVar9 = pbVar12;
          if (!bVar19) goto LAB_00443d80;
          pbVar9 = pbVar12 + 1;
          if ((bVar6 < 0xc0) || ((pbVar12[1] & 0xc0) != 0x80)) break;
          do {
            bVar6 = pbVar9[1];
            pbVar9 = pbVar9 + 1;
          } while ((bVar6 & 0xc0) == 0x80);
          bVar19 = bVar6 != 0;
          uVar18 = uVar18 - 1;
          pbVar12 = pbVar9;
          if (uVar18 == 0) goto LAB_00443d80;
        }
        uVar18 = uVar18 - 1;
        bVar6 = pbVar12[1];
      }
    }
    else {
      uVar14 = (ulong)*(int *)(*(long *)(*param_1 + 0x28) + 0x88);
      if (uVar17 != 0) {
        uVar18 = uVar17 - 1;
        goto LAB_00443d0e;
      }
      if ((long)uVar14 < 1) goto LAB_004440d2;
      bVar6 = *pbVar9;
      bVar19 = bVar6 != 0;
      uVar17 = uVar14 - 1;
    }
LAB_00443d80:
    if ((uVar17 == 0) || (!bVar19)) {
      uVar14 = 0;
    }
    else {
      pbVar12 = pbVar9;
      do {
        pbVar13 = pbVar12 + 1;
        pbVar1 = pbVar12 + 1;
        bVar19 = 0xbf < bVar6;
        pbVar12 = pbVar13;
        bVar6 = *pbVar1;
        if (bVar19) {
          while ((bVar6 & 0xc0) == 0x80) {
            pbVar13 = pbVar12 + 1;
            pbVar12 = pbVar12 + 1;
            bVar6 = *pbVar13;
          }
        }
      } while ((bVar6 != 0) && (uVar17 = uVar17 - 1, uVar17 != 0));
      uVar14 = (long)pbVar12 - (long)pbVar9;
      if (0x7fffffff < uVar14) {
LAB_00443e10:
        *(undefined4 *)((long)param_1 + 0x24) = 0x12;
        sqlite3VdbeMemSetStr(*param_1,"string or blob too big",0xffffffffffffffff,1,0);
        return;
      }
    }
    uVar11 = 1;
  }
  setResultStrOrError(param_1,pbVar9,uVar14,uVar11,0xffffffffffffffff);
  return;
}

