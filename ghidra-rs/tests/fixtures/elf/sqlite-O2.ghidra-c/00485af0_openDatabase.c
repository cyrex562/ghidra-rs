
int openDatabase(undefined8 param_1,undefined8 *param_2,uint param_3,undefined8 param_4)

{
  undefined1 uVar1;
  code *pcVar2;
  int iVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  ulong uVar6;
  int iVar7;
  long lVar8;
  undefined8 *puVar9;
  char cVar10;
  uint uVar11;
  long lVar12;
  long in_FS_OFFSET;
  byte bVar13;
  uint local_5c;
  long local_58;
  long local_50;
  undefined8 local_48;
  long local_40;
  
  bVar13 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  *param_2 = 0;
  local_58 = 0;
  local_50 = 0;
  local_5c = param_3;
  iVar3 = sqlite3_initialize();
  if (iVar3 != 0) goto LAB_00485db0;
  cVar10 = '\0';
  if (((DAT_004d9164 != '\0') && ((local_5c & 0x8000) == 0)) &&
     (cVar10 = '\x01', (local_5c & 0x10000) == 0)) {
    cVar10 = DAT_004d9165;
  }
  if ((local_5c & 0x40000) == 0) {
    uVar11 = local_5c;
    if (DAT_004d92ac != 0) {
      uVar11 = local_5c | 0x20000;
    }
  }
  else {
    uVar11 = local_5c & 0xfffdffff;
  }
  local_5c = uVar11 & 0xfff600e7;
  puVar4 = (undefined8 *)sqlite3Malloc(0x300);
  if (puVar4 == (undefined8 *)0x0) {
LAB_00485e20:
    lVar8 = 0;
LAB_00485e22:
    iVar3 = sqlite3_errcode(puVar4);
    if ((char)iVar3 == '\a') goto LAB_00485d88;
LAB_00485e35:
    if (iVar3 != 0) {
      *(undefined1 *)((long)puVar4 + 0x6d) = 0xba;
    }
    *param_2 = puVar4;
  }
  else {
    *puVar4 = 0;
    puVar4[0x5f] = 0;
    puVar9 = (undefined8 *)((ulong)(puVar4 + 1) & 0xfffffffffffffff8);
    for (uVar6 = (ulong)(((int)puVar4 -
                         (int)(undefined8 *)((ulong)(puVar4 + 1) & 0xfffffffffffffff8)) + 0x300U >>
                        3); uVar6 != 0; uVar6 = uVar6 - 1) {
      *puVar9 = 0;
      puVar9 = puVar9 + (ulong)bVar13 * -2 + 1;
    }
    if (cVar10 != '\0') {
      puVar4[3] = 8;
    }
    *(undefined1 *)((long)puVar4 + 0x6d) = 0x6d;
    *(undefined1 *)((long)puVar4 + 0x61) = 1;
    *(undefined1 *)((long)puVar4 + 0x66) = 0xff;
    puVar4[0x11] = 0x3b9aca003b9aca00;
    puVar4[0x12] = 0x3e8000007d0;
    *(undefined4 *)(puVar4 + 5) = 2;
    *(int *)((long)puVar4 + 0x54) =
         (int)CONCAT71((uint7)(uint3)(-(uint)((uVar11 & 0x2000000) != 0) >> 8),0xff);
    puVar4[0x13] = 0xee6b280000001f4;
    puVar4[0x14] = 0xa0000007f;
    puVar4[4] = puVar4 + 0x52;
    puVar4[0x15] = 0x7ffe0000c350;
    puVar4[0x16] = 1000;
    uVar5 = DAT_004d9288;
    *(undefined4 *)(puVar4 + 0x33) = 1;
    puVar4[8] = uVar5;
    puVar4[0x19] = &sqlite3StdType;
    puVar4[6] = 0xe00480e0;
    createCollation(puVar4,"BINARY",1,0,binCollFunc,0);
    createCollation(puVar4,"BINARY",3,0,binCollFunc,0);
    createCollation(puVar4,"BINARY",2,0,binCollFunc,0);
    createCollation(puVar4,"NOCASE",1,0,nocaseCollatingFunc,0);
    createCollation(puVar4,"RTRIM",1,0,rtrimCollFunc,0);
    if (*(char *)((long)puVar4 + 99) != '\0') goto LAB_00485e20;
    *(uint *)((long)puVar4 + 0x4c) = uVar11 & 0xfff600e7;
    if ((0x46U >> (uVar11 & 7) & 1) != 0) {
      iVar3 = sqlite3ParseUri_constprop_0(param_4,param_1,&local_5c,puVar4,&local_58,&local_50);
      lVar8 = local_58;
      if (iVar3 != 0) {
        if (iVar3 == 7) {
          sqlite3OomFault(puVar4,7);
        }
        lVar12 = local_50;
        if (local_50 == 0) {
        }
        goto LAB_00485d60;
      }
      iVar3 = sqlite3BtreeOpen(*puVar4,local_58,puVar4,puVar4[4] + 8,0,local_5c | 0x100);
      if (iVar3 == 0) {
        lVar12 = puVar4[4];
        puVar9 = *(undefined8 **)(lVar12 + 8);
        *(undefined8 *)(puVar9[1] + 8) = *puVar9;
        uVar5 = sqlite3SchemaGet(puVar4);
        *(undefined8 *)(lVar12 + 0x18) = uVar5;
        if (*(char *)((long)puVar4 + 99) == '\0') {
          uVar1 = *(undefined1 *)(*(long *)(puVar4[4] + 0x18) + 0x71);
          *(undefined1 *)(puVar4 + 0xc) = uVar1;
          uVar5 = sqlite3FindCollSeq_part_0(puVar4,uVar1,"BINARY",0);
          puVar4[2] = uVar5;
        }
        lVar12 = puVar4[4];
        uVar5 = sqlite3SchemaGet(puVar4,0);
        *(undefined8 *)(lVar12 + 0x38) = uVar5;
        puVar9 = (undefined8 *)puVar4[4];
        *puVar9 = &DAT_004b709e;
        *(undefined1 *)(puVar9 + 2) = 3;
        puVar9[4] = &DAT_004b788e;
        *(undefined1 *)(puVar9 + 6) = 1;
        *(undefined1 *)((long)puVar4 + 0x6d) = 0x76;
        if (*(char *)((long)puVar4 + 99) == '\0') {
          *(undefined4 *)(puVar4 + 10) = 0;
          if (puVar4[0x31] != 0) {
            sqlite3ErrorFinish(puVar4,0);
          }
          iVar3 = sqlite3_overload_function(puVar4,"MATCH",2);
          if (iVar3 == 7) {
            sqlite3OomFault(puVar4);
          }
          iVar3 = sqlite3_errcode(puVar4);
          if ((iVar3 == 0) &&
             ((DAT_004d92f0 == (code *)0x0 || (iVar3 = (*DAT_004d92f0)(500), iVar3 == 0)))) {
            if (sqlite3Autoext != 0) {
              uVar6 = 0;
              do {
                pcVar2 = *(code **)(DAT_004db548 + uVar6 * 8);
                local_48 = 0;
                if ((pcVar2 != (code *)0x0) && (iVar3 = (*pcVar2)(puVar4,&local_48,0), iVar3 != 0))
                {
                  sqlite3ErrorWithMsg(puVar4,iVar3,"automatic extension loading failed: %s",local_48
                                     );
                  sqlite3_free(local_48);
                  goto LAB_0048608d;
                }
                sqlite3_free(local_48);
                uVar11 = (int)uVar6 + 1;
                uVar6 = (ulong)uVar11;
              } while (uVar11 < sqlite3Autoext);
              local_48 = 0;
              sqlite3_free(0);
            }
LAB_0048608d:
            iVar3 = sqlite3_errcode(puVar4);
            if (iVar3 != 0) goto LAB_00485e22;
          }
          else {
            *(int *)(puVar4 + 10) = iVar3;
            sqlite3ErrorFinish(puVar4,iVar3);
          }
          setupLookaside(puVar4,0,DAT_004d9174,DAT_004d9178);
          puVar4[0x2d] = 1000;
          puVar4[0x2c] = sqlite3WalDefaultHook;
        }
      }
      else {
        iVar7 = 7;
        if (iVar3 != 0xc0a) {
          iVar7 = iVar3;
        }
        *(int *)(puVar4 + 10) = iVar7;
        sqlite3ErrorFinish(puVar4,iVar7);
      }
      goto LAB_00485e22;
    }
    lVar8 = 0;
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x297ba,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    lVar12 = 0;
LAB_00485d60:
    sqlite3ErrorWithMsg(puVar4);
    sqlite3_free(lVar12);
    iVar3 = sqlite3_errcode(puVar4);
    if ((char)iVar3 != '\a') goto LAB_00485e35;
LAB_00485d88:
    sqlite3Close(puVar4,0);
    *param_2 = 0;
  }
  if (lVar8 != 0) {
    for (; (((*(char *)(lVar8 + -1) != '\0' || (*(char *)(lVar8 + -2) != '\0')) ||
            (*(char *)(lVar8 + -3) != '\0')) || (*(char *)(lVar8 + -4) != '\0')); lVar8 = lVar8 + -1
        ) {
    }
    sqlite3_free(lVar8 + -4);
  }
LAB_00485db0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

