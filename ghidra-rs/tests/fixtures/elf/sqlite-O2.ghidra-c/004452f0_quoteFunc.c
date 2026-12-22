
void quoteFunc(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  ushort uVar2;
  double *pdVar3;
  char cVar4;
  int iVar5;
  long lVar6;
  undefined2 *puVar7;
  long lVar8;
  char *pcVar9;
  undefined1 *puVar10;
  int iVar11;
  long in_FS_OFFSET;
  double dVar12;
  double local_60;
  undefined1 local_58 [56];
  long local_20;
  
  pdVar3 = (double *)*param_3;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar2 = *(ushort *)(pdVar3 + 1);
  bVar1 = aType_70[uVar2 & 0x3f];
  if (bVar1 == 3) {
    if (((~uVar2 & 0x202) == 0) && (*(char *)((long)pdVar3 + 10) == '\x01')) {
      pcVar9 = (char *)pdVar3[2];
    }
    else {
      if ((uVar2 & 1) != 0) goto LAB_004453d4;
      pcVar9 = (char *)valueToText(pdVar3,1);
    }
    if (pcVar9 != (char *)0x0) {
      cVar4 = *pcVar9;
      if (cVar4 == '\0') {
        lVar6 = 3;
      }
      else {
        lVar6 = 1;
        lVar8 = 0;
        while( true ) {
          lVar8 = lVar8 + (ulong)(cVar4 == '\'');
          cVar4 = pcVar9[lVar6];
          if (cVar4 == '\0') break;
          lVar6 = lVar6 + 1;
        }
        lVar6 = lVar8 + 3 + (long)(int)lVar6;
      }
      puVar10 = (undefined1 *)contextMalloc(param_1,lVar6);
      if (puVar10 != (undefined1 *)0x0) {
        *puVar10 = 0x27;
        cVar4 = *pcVar9;
        if (cVar4 == '\0') {
          lVar6 = 2;
          iVar5 = 2;
          lVar8 = 1;
        }
        else {
          iVar11 = 1;
          do {
            while( true ) {
              iVar5 = iVar11 + 1;
              puVar10[iVar11] = cVar4;
              if (*pcVar9 != '\'') break;
              lVar6 = (long)iVar5;
              pcVar9 = pcVar9 + 1;
              iVar5 = iVar11 + 2;
              puVar10[lVar6] = 0x27;
              cVar4 = *pcVar9;
              iVar11 = iVar5;
              if (cVar4 == '\0') goto LAB_00445672;
            }
            cVar4 = pcVar9[1];
            pcVar9 = pcVar9 + 1;
            iVar11 = iVar5;
          } while (cVar4 != '\0');
LAB_00445672:
          lVar8 = (long)iVar5;
          iVar5 = iVar5 + 1;
          lVar6 = (long)iVar5;
        }
        puVar10[lVar8] = 0x27;
        puVar10[lVar6] = 0;
        if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
          setResultStrOrError(param_1,puVar10,iVar5,1,sqlite3_free);
          return;
        }
        goto LAB_004456f3;
      }
    }
  }
  else if (bVar1 < 4) {
    if (bVar1 == 1) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3VdbeMemCopy(*param_1,pdVar3);
        return;
      }
      goto LAB_004456f3;
    }
    if (bVar1 != 2) goto LAB_00445510;
    if ((uVar2 & 8) == 0) {
      if ((uVar2 & 0x24) == 0) {
        dVar12 = 0.0;
        if ((uVar2 & 0x12) != 0) {
          dVar12 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar3 + 10),
                                               *(undefined4 *)((long)pdVar3 + 0xc),pdVar3[2]);
        }
      }
      else {
        dVar12 = (double)(long)*pdVar3;
      }
    }
    else {
      dVar12 = *pdVar3;
    }
    sqlite3_snprintf(0x32,local_58,"%!.15g");
    sqlite3AtoF(local_58,&local_60,0x14,1);
    if (dVar12 != local_60) {
      sqlite3_snprintf(0x32,local_58,&DAT_004b7878);
    }
    setResultStrOrError(param_1,local_58,0xffffffff,1,0xffffffffffffffff);
  }
  else {
    if (bVar1 != 4) {
LAB_00445510:
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        setResultStrOrError(param_1,"NULL",4,1,0);
        return;
      }
      goto LAB_004456f3;
    }
    lVar6 = sqlite3_value_blob();
    iVar5 = sqlite3ValueBytes(*param_3,1);
    puVar7 = (undefined2 *)contextMalloc(param_1,(long)iVar5 * 2 + 4);
    if (puVar7 != (undefined2 *)0x0) {
      lVar8 = 0;
      if (0 < iVar5) {
        do {
          *(char *)(puVar7 + lVar8 + 1) = "0123456789ABCDEF%_"[*(byte *)(lVar6 + lVar8) >> 4];
          *(char *)((long)puVar7 + lVar8 * 2 + 3) =
               "0123456789ABCDEF%_"[*(byte *)(lVar6 + lVar8) & 0xf];
          lVar8 = lVar8 + 1;
        } while (iVar5 != lVar8);
      }
      *(undefined2 *)((long)puVar7 + (long)(iVar5 * 2) + 2) = 0x27;
      *puVar7 = 0x2758;
      setResultStrOrError(param_1,puVar7,0xffffffff,1,0xffffffffffffffff);
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3_free(puVar7);
        return;
      }
      goto LAB_004456f3;
    }
  }
LAB_004453d4:
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004456f3:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

