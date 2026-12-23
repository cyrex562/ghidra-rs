
void dropColumnFunc(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  char cVar1;
  ushort uVar2;
  uint uVar3;
  int iVar4;
  uint *puVar5;
  long lVar6;
  long *plVar7;
  undefined8 uVar8;
  long *plVar9;
  char *pcVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  long lVar14;
  undefined8 uVar15;
  undefined1 auStack_1e0 [312];
  long local_a8;
  long *local_58;
  
  puVar5 = (uint *)*param_3;
  uVar2 = (ushort)puVar5[2];
  lVar12 = *(long *)(*param_1 + 0x28);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) != 0) && (*(long *)(puVar5 + 4) != 0)) {
        uVar13 = memIntValue();
        goto LAB_010ee37c;
      }
      uVar13 = 0;
      lVar6 = param_3[1];
    }
    else {
      uVar13 = doubleToInt64(*(undefined8 *)puVar5);
LAB_010ee37c:
      lVar6 = param_3[1];
    }
    if (lVar6 != 0) goto LAB_010ee398;
  }
  else {
    uVar13 = (ulong)*puVar5;
    lVar6 = param_3[1];
    if (lVar6 != 0) {
LAB_010ee398:
      if ((((*(ushort *)(lVar6 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar6 + 10) == '\x01')) {
        lVar6 = *(long *)(lVar6 + 0x10);
        goto LAB_010ee3d4;
      }
      if ((*(ushort *)(lVar6 + 8) & 1) == 0) {
        lVar6 = valueToText(lVar6,1);
        goto LAB_010ee3d4;
      }
    }
  }
  lVar6 = 0;
LAB_010ee3d4:
  plVar7 = (long *)param_3[2];
  uVar2 = *(ushort *)(plVar7 + 1);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (plVar7[2] == 0)) {
        lVar14 = 0;
      }
      else {
        lVar14 = memIntValue();
      }
    }
    else {
      lVar14 = doubleToInt64(*plVar7);
    }
  }
  else {
    lVar14 = *plVar7;
  }
  uVar15 = *(undefined8 *)(lVar12 + 0x1f0);
  uVar8 = *(undefined8 *)
           (*(long *)(lVar12 + 0x20) +
           (-(uVar13 >> 0x1f & 1) & 0xffffffe000000000 | (uVar13 & 0xffffffff) << 5));
  *(undefined8 *)(lVar12 + 0x1f0) = 0;
  uVar3 = renameParseSql(auStack_1e0,uVar8,lVar12,lVar6,(int)uVar13 == 1);
  if (uVar3 == 0) {
    if (local_a8 != 0) {
      iVar4 = (int)*(short *)(local_a8 + 0x36);
      if ((iVar4 != 1) && ((int)lVar14 < iVar4)) {
        plVar7 = (long *)(*(long *)(local_a8 + 8) + ((lVar14 << 0x20) >> 0x1c));
        plVar9 = (long *)0x0;
        lVar11 = *plVar7;
        if ((lVar11 != 0) && (local_58 != (long *)0x0)) {
          plVar9 = local_58;
          do {
            if (*plVar9 == lVar11) break;
            plVar9 = (long *)plVar9[3];
          } while (plVar9 != (long *)0x0);
        }
        if ((int)lVar14 < iVar4 + -1) {
          for (; *local_58 != plVar7[2]; local_58 = (long *)local_58[3]) {
          }
          lVar14 = local_58[1];
          pcVar10 = (char *)plVar9[1];
        }
        else {
          pcVar10 = (char *)plVar9[1];
          lVar14 = lVar6 + *(int *)(local_a8 + 0x40);
          cVar1 = *pcVar10;
          while ((cVar1 != '\0' && (cVar1 != ','))) {
            pcVar10 = pcVar10 + -1;
            plVar9[1] = (long)pcVar10;
            cVar1 = *pcVar10;
          }
        }
        lVar6 = sqlite3MPrintf(lVar12,"%.*s%s",(long)pcVar10 - lVar6,lVar6,lVar14);
        setResultStrOrError(param_1,lVar6,0xffffffff,1,0xffffffffffffffff);
        if (lVar6 != 0) {
          if (sqlite3Config != 0) {
            iVar4 = (*DAT_01118580)(lVar6);
            sqlite3Stat = sqlite3Stat - iVar4;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar6);
        }
        renameParseCleanup(auStack_1e0);
        *(undefined8 *)(lVar12 + 0x1f0) = uVar15;
        return;
      }
    }
    uVar3 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1adcf,&DAT_01004379);
  }
  renameParseCleanup(auStack_1e0);
  lVar6 = *param_1;
  *(undefined8 *)(lVar12 + 0x1f0) = uVar15;
  *(uint *)((long)param_1 + 0x24) = uVar3;
  if ((*(byte *)(lVar6 + 8) & 1) != 0) {
    if (uVar3 == 2) {
      pcVar10 = "unknown error";
    }
    else {
      pcVar10 = (&sqlite3ErrStr_aMsg)[uVar3];
    }
    sqlite3VdbeMemSetStr(lVar6,pcVar10,0xffffffffffffffff,1,0);
  }
  return;
}

