
void sqlite3AddPrimaryKey
               (undefined8 *param_1,uint *param_2,undefined4 param_3,int param_4,int param_5)

{
  uint uVar1;
  char cVar2;
  byte bVar3;
  ushort uVar4;
  short sVar5;
  char *pcVar6;
  long *plVar7;
  byte *pbVar8;
  char *pcVar9;
  byte *pbVar10;
  ulong uVar11;
  undefined8 *puVar12;
  ulong uVar13;
  long lVar14;
  
  puVar12 = (undefined8 *)param_1[0x27];
  if (puVar12 != (undefined8 *)0x0) {
    if ((*(uint *)(puVar12 + 6) >> 2 & 1) == 0) {
      *(uint *)(puVar12 + 6) = *(uint *)(puVar12 + 6) | 4;
      if (param_2 == (uint *)0x0) {
        uVar13 = (long)*(short *)((long)puVar12 + 0x36) - 1;
        lVar14 = puVar12[1] + uVar13 * 0x10;
        uVar4 = *(ushort *)(lVar14 + 0xe);
        *(ushort *)(lVar14 + 0xe) = uVar4 | 1;
        if ((uVar4 & 0x60) != 0) {
          sqlite3ErrorMsg(param_1,"generated columns cannot be part of the PRIMARY KEY");
        }
        goto LAB_0108a0c0;
      }
      uVar1 = *param_2;
      if (0 < (int)uVar1) {
        uVar11 = 0;
        lVar14 = 0;
        uVar13 = 0xffffffff;
LAB_01089f20:
        pcVar6 = *(char **)(param_2 + uVar11 * 6 + 2);
        while ((pcVar6 != (char *)0x0 && (((byte)pcVar6[5] >> 4 & 1) != 0))) {
          pcVar6 = *(char **)(pcVar6 + 0x10);
        }
        cVar2 = *pcVar6;
        pcVar9 = pcVar6;
        if (cVar2 == 't') {
LAB_01089f64:
          *pcVar9 = ';';
          cVar2 = *pcVar6;
LAB_01089f6c:
          if (cVar2 == ';') {
            sVar5 = *(short *)((long)puVar12 + 0x36);
            if (0 < sVar5) {
              uVar13 = 0;
LAB_01089f90:
              pbVar10 = *(byte **)(puVar12[1] + uVar13 * 0x10);
              pbVar8 = *(byte **)(pcVar6 + 8);
              do {
                bVar3 = *pbVar8;
                if (bVar3 == *pbVar10) {
                  if (bVar3 == 0) {
                    lVar14 = puVar12[1] + uVar13 * 0x10;
                    uVar4 = *(ushort *)(lVar14 + 0xe);
                    *(ushort *)(lVar14 + 0xe) = uVar4 | 1;
                    if ((uVar4 & 0x60) != 0) {
                      sqlite3ErrorMsg(param_1,"generated columns cannot be part of the PRIMARY KEY")
                      ;
                    }
                    goto LAB_01089f14;
                  }
                }
                else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar10])
                goto LAB_01089fd0;
                pbVar8 = pbVar8 + 1;
                pbVar10 = pbVar10 + 1;
              } while( true );
            }
            uVar13 = 0;
          }
        }
        else {
          if (cVar2 != 'p') goto LAB_01089f6c;
          pcVar9 = *(char **)(pcVar6 + 0x10);
          if (*pcVar9 == 't') goto LAB_01089f64;
        }
        goto LAB_01089f14;
      }
      goto LAB_0108a128;
    }
    sqlite3ErrorMsg(param_1,"table \"%s\" has more than one primary key",*puVar12);
  }
  goto joined_r0x0108a13c;
LAB_01089fd0:
  uVar13 = uVar13 + 1;
  if (uVar13 == (long)(int)sVar5) goto code_r0x01089fdc;
  goto LAB_01089f90;
code_r0x01089fdc:
  uVar13 = (ulong)(uint)(int)sVar5;
LAB_01089f14:
  uVar11 = uVar11 + 1;
  if (uVar11 == uVar1) goto LAB_0108a054;
  goto LAB_01089f20;
LAB_0108a054:
  if (uVar1 == 1) {
LAB_0108a0c0:
    if (((lVar14 != 0) && (param_5 != 1)) && ((*(byte *)(lVar14 + 8) & 0xf0) == 0x40)) {
      if ((param_2 != (uint *)0x0) && (1 < *(byte *)((long)param_1 + 0x10c))) {
        lVar14 = *(long *)(param_2 + 2);
        while ((lVar14 != 0 && ((*(byte *)(lVar14 + 5) >> 4 & 1) != 0))) {
          lVar14 = *(long *)(lVar14 + 0x10);
        }
        plVar7 = (long *)param_1[0x31];
        if (plVar7 != (long *)0x0) {
          do {
            if (*plVar7 == lVar14) {
              *plVar7 = (long)puVar12 + 0x34;
              break;
            }
            plVar7 = (long *)plVar7[3];
          } while (plVar7 != (long *)0x0);
        }
      }
      *(short *)((long)puVar12 + 0x34) = (short)uVar13;
      *(char *)((long)puVar12 + 0x3e) = (char)param_3;
      *(uint *)(puVar12 + 6) = *(uint *)(puVar12 + 6) | param_4 << 3;
      if (param_2 == (uint *)0x0) {
        return;
      }
      uVar1 = *param_2;
      uVar13 = (ulong)uVar1;
      *(char *)((long)param_1 + 0x10a) = (char)param_2[6];
      if (0 < (int)uVar1) {
        pbVar8 = (byte *)((long)param_2 + 0x19);
        do {
          if ((*pbVar8 >> 5 & 1) != 0) {
            pcVar6 = "FIRST";
            if (pbVar8[-1] != 3 && pbVar8[-1] != 0) {
              pcVar6 = "LAST";
            }
            sqlite3ErrorMsg(param_1,"unsupported use of NULLS %s",pcVar6);
            break;
          }
          uVar13 = uVar13 - 1;
          pbVar8 = pbVar8 + 0x18;
        } while (uVar13 != 0);
      }
      goto LAB_0108a02c;
    }
  }
LAB_0108a128:
  if (param_4 == 0) {
    sqlite3CreateIndex(param_1,0,0,0,param_2,param_3,0,0,param_5,0,2);
    return;
  }
  sqlite3ErrorMsg(param_1,"AUTOINCREMENT is only allowed on an INTEGER PRIMARY KEY");
joined_r0x0108a13c:
  if (param_2 == (uint *)0x0) {
    return;
  }
LAB_0108a02c:
  exprListDeleteNN(*param_1,param_2);
  return;
}

