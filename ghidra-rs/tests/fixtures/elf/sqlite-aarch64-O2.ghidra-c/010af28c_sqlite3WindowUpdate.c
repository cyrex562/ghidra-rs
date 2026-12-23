
void sqlite3WindowUpdate(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3,long param_4)

{
  undefined4 uVar1;
  undefined4 uVar2;
  char cVar3;
  byte bVar4;
  undefined1 uVar5;
  int iVar6;
  undefined8 *puVar7;
  char *pcVar8;
  undefined8 uVar9;
  long lVar10;
  undefined8 uVar11;
  byte *pbVar12;
  byte *pbVar13;
  undefined8 uVar14;
  undefined **ppuVar15;
  long *plVar16;
  int local_24;
  
  if (((byte *)*param_3 != (byte *)0x0) && (*(char *)(param_3 + 4) == '\0')) {
joined_r0x010af30c:
    if (param_2 == (undefined8 *)0x0) {
      sqlite3ErrorMsg(param_1,"no such window: %s");
      return;
    }
    pbVar12 = (byte *)*param_2;
    pbVar13 = (byte *)*param_3;
    do {
      bVar4 = *pbVar12;
      if (bVar4 == *pbVar13) {
        if (bVar4 == 0) {
          uVar14 = sqlite3ExprListDup(*param_1,param_2[2],0);
          uVar11 = *param_1;
          uVar9 = param_2[3];
          param_3[2] = uVar14;
          uVar14 = sqlite3ExprListDup(uVar11,uVar9,0);
          lVar10 = param_2[5];
          param_3[3] = uVar14;
          if (lVar10 == 0) {
            uVar14 = 0;
          }
          else {
            uVar14 = exprDup(*param_1,lVar10,0,0);
          }
          lVar10 = param_2[6];
          param_3[5] = uVar14;
          if (lVar10 == 0) {
            uVar14 = 0;
          }
          else {
            uVar14 = exprDup(*param_1,lVar10,0,0);
          }
          param_3[6] = uVar14;
          *(undefined2 *)((long)param_3 + 0x21) = *(undefined2 *)((long)param_2 + 0x21);
          cVar3 = *(char *)(param_2 + 4);
          uVar5 = *(undefined1 *)((long)param_2 + 0x24);
          *(char *)(param_3 + 4) = cVar3;
          *(undefined1 *)((long)param_3 + 0x24) = uVar5;
          goto joined_r0x010af40c;
        }
      }
      else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar13]) goto LAB_010af354;
      pbVar12 = pbVar12 + 1;
      pbVar13 = pbVar13 + 1;
    } while( true );
  }
  sqlite3WindowChain(param_1,param_3,param_2);
  cVar3 = *(char *)(param_3 + 4);
joined_r0x010af40c:
  if (((cVar3 == 'Y') && ((param_3[5] != 0 || (param_3[6] != 0)))) &&
     (((int *)param_3[3] == (int *)0x0 || (*(int *)param_3[3] != 1)))) {
    pcVar8 = "RANGE with offset PRECEDING/FOLLOWING requires one ORDER BY expression";
  }
  else {
    if ((*(byte *)(param_4 + 6) & 1) == 0) goto LAB_010af430;
    if (param_3[9] == 0) {
      pcVar8 = *(char **)(param_4 + 0x38);
      uVar14 = *param_1;
      if (pcVar8 == "row_number") {
        ppuVar15 = &PTR_row_numberName_01107878;
      }
      else if (pcVar8 == "dense_rank") {
        ppuVar15 = (undefined **)&UNK_01107890;
      }
      else if (pcVar8 == "rank") {
        ppuVar15 = (undefined **)&UNK_011078a8;
      }
      else if (pcVar8 == "percent_rank") {
        ppuVar15 = (undefined **)&UNK_011078c0;
      }
      else if (pcVar8 == "cume_dist") {
        ppuVar15 = (undefined **)&UNK_011078d8;
      }
      else if (pcVar8 == "ntile") {
        ppuVar15 = (undefined **)&UNK_011078f0;
      }
      else if (pcVar8 == "lead") {
        ppuVar15 = (undefined **)&UNK_01107908;
      }
      else {
        if (pcVar8 != "lag") goto LAB_010af430;
        ppuVar15 = (undefined **)&UNK_01107920;
      }
      plVar16 = param_3 + 5;
      if (*plVar16 != 0) {
        sqlite3ExprDeleteNN(uVar14);
      }
      if (param_3[6] != 0) {
        sqlite3ExprDeleteNN(uVar14);
      }
      *plVar16 = 0;
      param_3[6] = 0;
      cVar3 = *(char *)((long)ppuVar15 + 0xc);
      uVar1 = *(undefined4 *)(ppuVar15 + 1);
      uVar2 = *(undefined4 *)(ppuVar15 + 2);
      *(undefined1 *)((long)param_3 + 0x24) = 0;
      *(char *)(param_3 + 4) = (char)uVar1;
      *(char *)((long)param_3 + 0x21) = cVar3;
      *(char *)((long)param_3 + 0x22) = (char)uVar2;
      if (cVar3 == 'V') {
        local_24 = 0;
        iVar6 = sqlite3GetInt32("1",&local_24);
        uVar9 = 0x4a;
        if (iVar6 != 0) {
          uVar9 = 0x48;
        }
        puVar7 = (undefined8 *)sqlite3DbMallocRawNN(uVar14,uVar9);
        if (puVar7 != (undefined8 *)0x0) {
          puVar7[8] = 0;
          puVar7[1] = 0;
          *puVar7 = 0;
          puVar7[3] = 0;
          puVar7[2] = 0;
          *(undefined1 *)puVar7 = 0x9a;
          puVar7[5] = 0;
          puVar7[4] = 0;
          puVar7[7] = 0;
          puVar7[6] = 0;
          *(undefined2 *)((long)puVar7 + 0x32) = 0xffff;
          if (iVar6 == 0) {
            *(undefined2 *)(puVar7 + 9) = 0x31;
            puVar7[1] = puVar7 + 9;
          }
          else {
            uVar1 = 0x20800400;
            if (local_24 != 0) {
              uVar1 = 0x10800400;
            }
            *(undefined4 *)((long)puVar7 + 4) = uVar1;
            *(int *)(puVar7 + 1) = local_24;
          }
          *(undefined4 *)(puVar7 + 5) = 1;
        }
        *plVar16 = (long)puVar7;
      }
      goto LAB_010af430;
    }
    pcVar8 = "FILTER clause may only be used with aggregate window functions";
  }
  sqlite3ErrorMsg(param_1,pcVar8);
LAB_010af430:
  param_3[10] = param_4;
  return;
LAB_010af354:
  param_2 = (undefined8 *)param_2[8];
  goto joined_r0x010af30c;
}

