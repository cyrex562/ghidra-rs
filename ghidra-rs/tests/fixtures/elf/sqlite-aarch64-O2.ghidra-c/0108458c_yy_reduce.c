
void yy_reduce(long *param_1,uint param_2,undefined8 param_3,undefined8 param_4,long *param_5)

{
  ushort uVar1;
  undefined4 uVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  long lVar6;
  ____u8 puVar7;
  int *piVar8;
  undefined1 *puVar9;
  undefined2 uVar10;
  char *pcVar11;
  long lVar12;
  undefined8 uVar13;
  byte *pbVar14;
  uint *puVar15;
  undefined8 uVar16;
  ushort *puVar17;
  ulong uVar18;
  uint *puVar19;
  ulong uVar20;
  ulong uVar21;
  undefined8 *puVar22;
  long lVar23;
  long *plVar24;
  ulong uVar25;
  undefined8 uVar26;
  ____const_u8 puVar27;
  long lVar28;
  ulong in_stack_ffffffffffffff50;
  uint uVar29;
  long local_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  undefined8 local_70;
  
  lVar28 = *param_1;
  uVar21 = (ulong)param_2;
  uVar29 = (uint)(in_stack_ffffffffffffff50 >> 0x20);
  switch(uVar21) {
  case 0:
    *(undefined1 *)((long)param_5 + 0x10b) = 1;
    break;
  case 1:
    *(undefined1 *)((long)param_5 + 0x10b) = 2;
    break;
  case 2:
    sqlite3FinishCoding(param_5);
    break;
  case 3:
    sqlite3BeginTransaction(param_5,*(undefined4 *)(lVar28 + -0x10));
    break;
  case 4:
    *(undefined4 *)(lVar28 + 0x20) = 7;
    break;
  case 5:
  case 6:
  case 7:
  case 0x59:
  case 0x5b:
  case 0x140:
    *(uint *)(lVar28 + 8) = (uint)*(ushort *)(lVar28 + 2);
    break;
  case 8:
  case 9:
    sqlite3EndTransaction(param_5,*(undefined2 *)(lVar28 + -0x16));
    break;
  case 10:
    sqlite3Savepoint(param_5,0,lVar28 + 8);
    break;
  case 0xb:
    sqlite3Savepoint(param_5,1,lVar28 + 8);
    break;
  case 0xc:
    sqlite3Savepoint(param_5,2,lVar28 + 8);
    break;
  case 0xd:
    sqlite3StartTable(param_5,lVar28 + -0x10,lVar28 + 8,*(undefined4 *)(lVar28 + -0x58),0,0,
                      *(undefined4 *)(lVar28 + -0x28));
    break;
  case 0xe:
    lVar6 = *param_5;
    *(char *)((long)param_5 + 0x24) = *(char *)((long)param_5 + 0x24) + '\x01';
    *(undefined2 *)(lVar6 + 0x19c) = 0;
    *(int *)(lVar6 + 0x198) = *(int *)(lVar6 + 0x198) + 1;
    break;
  case 0xf:
  case 0x12:
  case 0x15:
  case 0x2f:
  case 0x31:
  case 0x3e:
  case 0x48:
  case 0x51:
  case 0x62:
  case 0xf1:
    *(undefined4 *)(lVar28 + 0x20) = 0;
    break;
  case 0x10:
    *(undefined4 *)(lVar28 + -0x28) = 1;
    break;
  case 0x11:
    *(uint *)(lVar28 + 8) = (uint)(*(char *)(*param_5 + 0xc5) == '\0');
    break;
  case 0x13:
    sqlite3EndTable(param_5,lVar28 + -0x28,lVar28 + -0x10,*(undefined4 *)(lVar28 + 8),0);
    break;
  case 0x14:
    sqlite3EndTable(param_5,0,0,0,*(undefined8 *)(lVar28 + 8));
    lVar6 = *(long *)(lVar28 + 8);
    goto joined_r0x0108487c;
  case 0x16:
    *(uint *)(lVar28 + -0x28) = *(uint *)(lVar28 + 8) | *(uint *)(lVar28 + -0x28);
    break;
  case 0x17:
    iVar3 = *(int *)(lVar28 + 0x10);
    uVar16 = *(undefined8 *)(lVar28 + 8);
    if ((iVar3 == 5) && (iVar4 = sqlite3_strnicmp(uVar16,"rowid",5), iVar4 == 0)) {
      *(undefined4 *)(lVar28 + -0x10) = 0x280;
    }
    else {
      *(undefined4 *)(lVar28 + -0x10) = 0;
      sqlite3ErrorMsg(param_5,"unknown table option: %.*s",iVar3,uVar16);
    }
    break;
  case 0x18:
    iVar3 = *(int *)(lVar28 + 0x10);
    uVar16 = *(undefined8 *)(lVar28 + 8);
    if ((iVar3 == 6) && (iVar4 = sqlite3_strnicmp(uVar16,"strict",6), iVar4 == 0)) {
      *(undefined4 *)(lVar28 + 8) = 0x10000;
    }
    else {
      sqlite3ErrorMsg(param_5,"unknown table option: %.*s",iVar3,uVar16);
      *(undefined4 *)(lVar28 + 8) = 0;
    }
    break;
  case 0x19:
    sqlite3AddColumn(param_5,*(undefined8 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + -8),
                     *(undefined8 *)(lVar28 + 8),*(undefined8 *)(lVar28 + 0x10));
    break;
  case 0x1a:
  case 0x41:
  case 0x68:
    *(undefined4 *)(lVar28 + 0x28) = 0;
    *(undefined8 *)(lVar28 + 0x20) = 0;
    break;
  case 0x1b:
    *(int *)(lVar28 + -0x38) =
         (*(int *)(lVar28 + 8) + *(int *)(lVar28 + 0x10)) - *(int *)(lVar28 + -0x40);
    break;
  case 0x1c:
    *(int *)(lVar28 + -0x68) =
         (*(int *)(lVar28 + 8) + *(int *)(lVar28 + 0x10)) - *(int *)(lVar28 + -0x70);
    break;
  case 0x1d:
    *(int *)(lVar28 + -8) =
         *(int *)(lVar28 + 0x10) + (*(int *)(lVar28 + 8) - *(int *)(lVar28 + -0x10));
    break;
  case 0x1e:
    *(undefined8 *)(lVar28 + 0x20) = param_3;
    break;
  case 0x1f:
    *(undefined8 *)(lVar28 + 0x20) = param_3;
    *(undefined8 *)(lVar28 + 0x28) = param_4;
    break;
  case 0x20:
  case 0x43:
    lVar6 = *(long *)(lVar28 + 8);
    param_5[0xd] = *(long *)(lVar28 + 0x10);
    param_5[0xc] = lVar6;
    break;
  case 0x21:
    lVar6 = *(long *)(lVar28 + -0x10);
    uVar16 = *(undefined8 *)(lVar28 + 8);
    lVar23 = lVar6 + (ulong)*(uint *)(lVar28 + -8);
    goto LAB_0108668c;
  case 0x22:
    uVar16 = *(undefined8 *)(lVar28 + -0x10);
    lVar23 = *(long *)(lVar28 + 8);
    lVar6 = *(long *)(lVar28 + -0x28) + 1;
    goto LAB_0108668c;
  case 0x23:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    lVar6 = *(long *)(lVar28 + -0x28);
    lVar23 = *(long *)(lVar28 + -0x10) + (ulong)*(uint *)(lVar28 + -8);
LAB_0108668c:
    sqlite3AddDefaultValue(param_5,uVar16,lVar6,lVar23);
    break;
  case 0x24:
    uVar16 = sqlite3PExpr(param_5,0xac,*(undefined8 *)(lVar28 + 8),0);
    sqlite3AddDefaultValue
              (param_5,uVar16,*(undefined8 *)(lVar28 + -0x28),
               *(long *)(lVar28 + -0x10) + (ulong)*(uint *)(lVar28 + -8));
    break;
  case 0x25:
    lVar6 = tokenExpr(param_5,0x74,*(undefined8 *)(lVar28 + 8),*(undefined8 *)(lVar28 + 0x10));
    if (lVar6 != 0) {
      sqlite3ExprIdToTrueFalse(lVar6);
    }
    sqlite3AddDefaultValue
              (param_5,lVar6,*(long *)(lVar28 + 8),
               *(long *)(lVar28 + 8) + (ulong)*(uint *)(lVar28 + 0x10));
    break;
  case 0x26:
    sqlite3AddNotNull(param_5,*(undefined4 *)(lVar28 + 8));
    break;
  case 0x27:
    sqlite3AddPrimaryKey
              (param_5,0,*(undefined4 *)(lVar28 + -0x10),*(undefined4 *)(lVar28 + 8),
               *(undefined4 *)(lVar28 + -0x28));
    break;
  case 0x28:
    uVar2 = *(undefined4 *)(lVar28 + 8);
    uVar16 = 0;
    goto LAB_0108645c;
  case 0x29:
    uVar16 = *(undefined8 *)(lVar28 + -0x10);
    uVar13 = *(undefined8 *)(lVar28 + -0x28);
    uVar26 = *(undefined8 *)(lVar28 + 8);
    goto LAB_01086638;
  case 0x2a:
    sqlite3CreateForeignKey
              (param_5,0,lVar28 + -0x28,*(undefined8 *)(lVar28 + -0x10),*(undefined4 *)(lVar28 + 8))
    ;
    break;
  case 0x2b:
    lVar6 = param_5[0x27];
    goto joined_r0x01085e54;
  case 0x2c:
    sqlite3AddCollateType(param_5,lVar28 + 8);
    break;
  case 0x2d:
    sqlite3AddGenerated(param_5,*(undefined8 *)(lVar28 + -0x10),0);
    break;
  case 0x2e:
    sqlite3AddGenerated(param_5,*(undefined8 *)(lVar28 + -0x28),lVar28 + 8);
    break;
  case 0x30:
  case 0x60:
  case 0x79:
  case 0x89:
    *(undefined4 *)(lVar28 + 8) = 1;
    break;
  case 0x32:
    *(uint *)(lVar28 + -0x10) =
         *(uint *)(lVar28 + -0x10) & (*(uint *)(lVar28 + 0xc) ^ 0xffffffff) | *(uint *)(lVar28 + 8);
    break;
  case 0x33:
    *(undefined8 *)(lVar28 + -0x10) = 0;
    break;
  case 0x34:
    *(undefined8 *)(lVar28 + -0x28) = 0;
    break;
  case 0x35:
    iVar3 = *(int *)(lVar28 + 8);
    uVar2 = 0xff;
    goto LAB_01084efc;
  case 0x36:
    uVar2 = 0xff00;
    iVar3 = *(int *)(lVar28 + 8) << 8;
LAB_01084efc:
    *(int *)(lVar28 + -0x28) = iVar3;
    *(undefined4 *)(lVar28 + -0x24) = uVar2;
    break;
  case 0x37:
    *(undefined4 *)(lVar28 + -0x10) = 8;
    break;
  case 0x38:
    *(undefined4 *)(lVar28 + -0x10) = 9;
    break;
  case 0x39:
    *(undefined4 *)(lVar28 + 8) = 10;
    break;
  case 0x3a:
    *(undefined4 *)(lVar28 + 8) = 7;
    break;
  case 0x3b:
  case 0x40:
    *(undefined4 *)(lVar28 + -0x10) = 0;
    break;
  case 0x3c:
    *(undefined4 *)(lVar28 + -0x28) = 0;
    break;
  case 0x3d:
  case 0x4c:
  case 0xab:
    *(undefined4 *)(lVar28 + -0x10) = *(undefined4 *)(lVar28 + 8);
    break;
  case 0x3f:
  case 0x50:
  case 0x8c:
  case 0xd5:
  case 0xd8:
  case 0xf2:
    *(undefined4 *)(lVar28 + -0x10) = 1;
    break;
  case 0x42:
    *(undefined4 *)(param_5 + 0xd) = 0;
    break;
  case 0x44:
    sqlite3AddPrimaryKey
              (param_5,*(undefined8 *)(lVar28 + -0x40),*(undefined4 *)(lVar28 + 8),
               *(undefined4 *)(lVar28 + -0x28),0);
    break;
  case 0x45:
    uVar16 = *(undefined8 *)(lVar28 + -0x28);
    uVar2 = *(undefined4 *)(lVar28 + 8);
LAB_0108645c:
    sqlite3CreateIndex(param_5,0,0,0,uVar16,uVar2,0,0,(ulong)uVar29 << 0x20,0,1);
    break;
  case 0x46:
    uVar16 = *(undefined8 *)(lVar28 + -0x28);
    uVar13 = *(undefined8 *)(lVar28 + -0x40);
    uVar26 = *(undefined8 *)(lVar28 + -0x10);
LAB_01086638:
    sqlite3AddCheckConstraint(param_5,uVar16,uVar13,uVar26);
    break;
  case 0x47:
    sqlite3CreateForeignKey
              (param_5,*(undefined8 *)(lVar28 + -0x88),lVar28 + -0x40,
               *(undefined8 *)(lVar28 + -0x28),*(undefined4 *)(lVar28 + -0x10));
    lVar6 = param_5[0x27];
joined_r0x01085e54:
    if (((lVar6 != 0) && (*(char *)(lVar6 + 0x3f) == '\0')) && (*(long *)(lVar6 + 0x48) != 0)) {
      *(char *)(*(long *)(lVar6 + 0x48) + 0x2c) = (char)*(undefined4 *)(lVar28 + 8);
    }
    break;
  case 0x49:
  case 0x4b:
    *(undefined4 *)(lVar28 + 0x20) = 0xb;
    break;
  case 0x4a:
    *(undefined4 *)(lVar28 + -0x28) = *(undefined4 *)(lVar28 + 8);
    break;
  case 0x4d:
    *(undefined4 *)(lVar28 + 8) = 4;
    break;
  case 0x4e:
  case 0xac:
    *(undefined4 *)(lVar28 + 8) = 5;
    break;
  case 0x4f:
    sqlite3DropTable(param_5,*(undefined8 *)(lVar28 + 8),0,*(undefined4 *)(lVar28 + -0x10));
    break;
  case 0x52:
    sqlite3CreateView(param_5,lVar28 + -0xb8,lVar28 + -0x58,lVar28 + -0x40,
                      *(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8),
                      *(undefined4 *)(lVar28 + -0xa0),*(undefined4 *)(lVar28 + -0x70));
    break;
  case 0x53:
    sqlite3DropTable(param_5,*(undefined8 *)(lVar28 + 8),1,*(undefined4 *)(lVar28 + -0x10));
    break;
  case 0x54:
    local_70 = 0;
    uStack_88 = 0;
    uStack_78 = 0;
    uStack_80 = 0;
    local_90 = 9;
    sqlite3Select(param_5,*(undefined8 *)(lVar28 + 8),&local_90);
    lVar6 = *(long *)(lVar28 + 8);
joined_r0x0108487c:
    if (lVar6 != 0) {
      clearSelect(*param_5,lVar6,1);
    }
    break;
  case 0x55:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    attachWithToSelect(param_5,uVar16,*(undefined8 *)(lVar28 + -0x10));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0x56:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    attachWithToSelect(param_5,uVar16,*(undefined8 *)(lVar28 + -0x10));
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
    break;
  case 0x57:
    lVar6 = *(long *)(lVar28 + 8);
    if (lVar6 != 0) {
      parserDoubleLinkSelect(param_5,lVar6);
    }
    *(long *)(lVar28 + 8) = lVar6;
    break;
  case 0x58:
    puVar9 = *(undefined1 **)(lVar28 + 8);
    lVar6 = *(long *)(lVar28 + -0x28);
    if (puVar9 == (undefined1 *)0x0) {
LAB_01086744:
      if (lVar6 != 0) {
        clearSelect(*param_5,lVar6,1);
      }
      puVar9 = (undefined1 *)0x0;
    }
    else {
      if (*(long *)(puVar9 + 0x50) != 0) {
        uStack_88 = (ulong)uStack_88._4_4_ << 0x20;
        parserDoubleLinkSelect(param_5,puVar9);
        uVar16 = sqlite3SrcListAppendFromTerm(param_5,0,0,0,&local_90,puVar9,0,0);
        puVar9 = (undefined1 *)sqlite3SelectNew(param_5,0,uVar16,0,0,0,0,0,0);
        if (puVar9 == (undefined1 *)0x0) goto LAB_01086744;
      }
      uVar2 = *(undefined4 *)(lVar28 + -0x10);
      *(long *)(puVar9 + 0x50) = lVar6;
      *puVar9 = (char)uVar2;
      if (lVar6 != 0) {
        *(uint *)(lVar6 + 4) = *(uint *)(lVar6 + 4) & 0xfffffbff;
      }
      *(uint *)(puVar9 + 4) = *(uint *)(puVar9 + 4) & 0xfffffbff;
      if (*(int *)(lVar28 + -0x10) != 0x86) {
        *(undefined1 *)((long)param_5 + 0x22) = 1;
        *(undefined1 **)(lVar28 + -0x28) = puVar9;
        break;
      }
    }
    *(undefined1 **)(lVar28 + -0x28) = puVar9;
    break;
  case 0x5a:
    *(undefined4 *)(lVar28 + -0x10) = 0x86;
    break;
  case 0x5c:
    uVar16 = sqlite3SelectNew(param_5,*(undefined8 *)(lVar28 + -0x88),
                              *(undefined8 *)(lVar28 + -0x70),*(undefined8 *)(lVar28 + -0x58),
                              *(undefined8 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + -0x28),
                              *(undefined8 *)(lVar28 + -0x10),*(undefined4 *)(lVar28 + -0xa0),
                              *(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0xb8) = uVar16;
    break;
  case 0x5d:
    lVar6 = sqlite3SelectNew(param_5,*(undefined8 *)(lVar28 + -0xa0),*(undefined8 *)(lVar28 + -0x88)
                             ,*(undefined8 *)(lVar28 + -0x70),*(undefined8 *)(lVar28 + -0x58),
                             *(undefined8 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + -0x10),
                             *(undefined4 *)(lVar28 + -0xb8),*(undefined8 *)(lVar28 + 8));
    *(long *)(lVar28 + -0xd0) = lVar6;
    if (lVar6 == 0) {
      lVar6 = *(long *)(lVar28 + -0x28);
      if (lVar6 != 0) {
        lVar23 = *param_5;
        do {
          lVar6 = *(long *)(lVar6 + 0x40);
          sqlite3WindowDelete(lVar23);
        } while (lVar6 != 0);
      }
    }
    else {
      *(undefined8 *)(lVar6 + 0x78) = *(undefined8 *)(lVar28 + -0x28);
    }
    break;
  case 0x5e:
    uVar16 = sqlite3SelectNew(param_5,*(undefined8 *)(lVar28 + -0x10),0,0,0,0,0,0x200,0);
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
    break;
  case 0x5f:
    lVar6 = *(long *)(lVar28 + -0x58);
    puVar9 = (undefined1 *)
             sqlite3SelectNew(param_5,*(undefined8 *)(lVar28 + -0x10),0,0,0,0,0,0x600,0);
    if (lVar6 != 0) {
      *(uint *)(lVar6 + 4) = *(uint *)(lVar6 + 4) & 0xfffffbff;
    }
    if (puVar9 == (undefined1 *)0x0) {
      *(long *)(lVar28 + -0x58) = lVar6;
      break;
    }
    *(long *)(puVar9 + 0x50) = lVar6;
    *puVar9 = 0x86;
    goto LAB_01086ad4;
  case 0x61:
    *(undefined4 *)(lVar28 + 8) = 2;
    break;
  case 99:
  case 0x69:
  case 0x6c:
  case 0x84:
  case 0x8e:
  case 0xe5:
  case 0xe8:
  case 0xed:
    *(undefined8 *)(lVar28 + 0x20) = 0;
    break;
  case 100:
    uVar16 = sqlite3ExprListAppend
                       (param_5,*(undefined8 *)(lVar28 + -0x58),*(undefined8 *)(lVar28 + -0x28));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    if (*(int *)(lVar28 + 0x10) != 0) {
      sqlite3ExprListSetName(param_5,uVar16,lVar28 + 8,1);
      uVar16 = *(undefined8 *)(lVar28 + -0x58);
    }
    sqlite3ExprListSetSpan
              (param_5,uVar16,*(undefined8 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + -0x10));
    break;
  case 0x65:
    uVar16 = sqlite3Expr(*param_5,0xb3,0);
    uVar16 = sqlite3ExprListAppend(param_5,*(undefined8 *)(lVar28 + -0x28),uVar16);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0x66:
    uVar16 = sqlite3PExpr(param_5,0xb3,0,0);
    uVar13 = sqlite3ExprAlloc(*param_5,0x3b,lVar28 + -0x28,1);
    uVar16 = sqlite3PExpr(param_5,0x8c,uVar13,uVar16);
    puVar9 = (undefined1 *)sqlite3ExprListAppend(param_5,*(undefined8 *)(lVar28 + -0x58),uVar16);
    goto LAB_01086ad4;
  case 0x67:
  case 0x72:
  case 0xfd:
  case 0xfe:
    *(undefined8 *)(lVar28 + -8) = *(undefined8 *)(lVar28 + 0x10);
    *(undefined8 *)(lVar28 + -0x10) = *(undefined8 *)(lVar28 + 8);
    break;
  case 0x6a:
    puVar15 = *(uint **)(lVar28 + 8);
    *(uint **)(lVar28 + -0x10) = puVar15;
    if (puVar15 == (uint *)0x0) break;
    uVar29 = *puVar15;
    uVar25 = (ulong)uVar29;
    if (1 < (int)uVar29) {
      if (uVar29 != 2) {
        uVar18 = uVar25 - 1;
        uVar20 = uVar18 & 0xfffffffffffffffe;
        uVar25 = uVar25 - (uVar18 & 0xfffffffffffffffe);
        puVar19 = puVar15 + (ulong)uVar29 * 0x1c + -0x43;
        do {
          uVar20 = uVar20 - 2;
          *(char *)(puVar19 + 0x38) = (char)puVar19[0x1c];
          *(char *)(puVar19 + 0x1c) = (char)*puVar19;
          puVar19 = puVar19 + -0x38;
        } while (uVar20 != 0);
        if (uVar18 == (uVar18 & 0xfffffffffffffffe)) goto LAB_0108490c;
      }
      uVar18 = uVar25 + 1;
      puVar19 = puVar15 + uVar25 * 0x1c + -0x27;
      do {
        uVar18 = uVar18 - 1;
        *(char *)(puVar19 + 0x1c) = (char)*puVar19;
        puVar19 = puVar19 + -0x1c;
      } while (2 < uVar18);
    }
LAB_0108490c:
    *(undefined1 *)(puVar15 + 0x11) = 0;
    break;
  case 0x6b:
    puVar15 = *(uint **)(lVar28 + -0x10);
    if ((puVar15 != (uint *)0x0) && (0 < (int)*puVar15)) {
      *(char *)(puVar15 + (ulong)*puVar15 * 0x1c + -0xb) = (char)*(undefined4 *)(lVar28 + 8);
    }
    break;
  case 0x6d:
    uVar16 = sqlite3SrcListAppendFromTerm
                       (param_5,*(undefined8 *)(lVar28 + -0x88),lVar28 + -0x70,lVar28 + -0x58,
                        lVar28 + -0x40,0,*(undefined8 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + 8)
                       );
    *(undefined8 *)(lVar28 + -0x88) = uVar16;
    sqlite3SrcListIndexedBy(param_5,uVar16,lVar28 + -0x28);
    break;
  case 0x6e:
    uVar16 = sqlite3SrcListAppendFromTerm
                       (param_5,*(undefined8 *)(lVar28 + -0xb8),lVar28 + -0xa0,lVar28 + -0x88,
                        lVar28 + -0x28,0,*(undefined8 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + 8)
                       );
    *(undefined8 *)(lVar28 + -0xb8) = uVar16;
    sqlite3SrcListFuncArgs(param_5,uVar16,*(undefined8 *)(lVar28 + -0x58));
    break;
  case 0x6f:
    uVar13 = *(undefined8 *)(lVar28 + -0x88);
    uVar16 = *(undefined8 *)(lVar28 + -0x58);
    uVar26 = *(undefined8 *)(lVar28 + -0x10);
    uVar5 = *(undefined8 *)(lVar28 + 8);
    goto LAB_01086824;
  case 0x70:
    if ((((*(long *)(lVar28 + -0x88) == 0) && (*(int *)(lVar28 + -0x20) == 0)) &&
        (*(long *)(lVar28 + -0x10) == 0)) && (*(long *)(lVar28 + 8) == 0)) {
      *(undefined8 *)(lVar28 + -0x88) = *(undefined8 *)(lVar28 + -0x58);
      break;
    }
    puVar15 = *(uint **)(lVar28 + -0x58);
    uVar29 = *puVar15;
    uVar25 = (ulong)uVar29;
    if (uVar29 == 1) {
      piVar8 = (int *)sqlite3SrcListAppendFromTerm
                                (param_5,*(long *)(lVar28 + -0x88),0,0,lVar28 + -0x28,0,
                                 *(undefined8 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + 8));
      *(int **)(lVar28 + -0x88) = piVar8;
      if (piVar8 != (int *)0x0) {
        iVar3 = *piVar8;
        lVar6 = *(long *)(lVar28 + -0x58);
        uVar16 = *(undefined8 *)(lVar6 + 0x10);
        *(undefined8 *)(piVar8 + (long)iVar3 * 0x1c + -0x16) = *(undefined8 *)(lVar6 + 0x18);
        *(undefined8 *)(piVar8 + (long)iVar3 * 0x1c + -0x18) = uVar16;
        *(undefined8 *)(piVar8 + (long)iVar3 * 0x1c + -0x10) = *(undefined8 *)(lVar6 + 0x30);
        if ((*(byte *)(lVar6 + 0x45) >> 2 & 1) != 0) {
          *(undefined8 *)(piVar8 + (long)iVar3 * 0x1c + -2) = *(undefined8 *)(lVar6 + 0x68);
          *(undefined8 *)(lVar6 + 0x68) = 0;
          *(ushort *)(lVar6 + 0x45) = *(ushort *)(lVar6 + 0x45) & 0xfffb;
          *(ushort *)((long)piVar8 + (long)iVar3 * 0x70 + -0x2b) =
               *(ushort *)((long)piVar8 + (long)iVar3 * 0x70 + -0x2b) | 4;
        }
        *(undefined8 *)(lVar6 + 0x30) = 0;
        *(undefined8 *)(lVar6 + 0x10) = 0;
        *(undefined8 *)(lVar6 + 0x18) = 0;
      }
      sqlite3SrcListDelete(*param_5,*(undefined8 *)(lVar28 + -0x58));
      break;
    }
    if (1 < (int)uVar29) {
      if (uVar29 != 2) {
        uVar18 = uVar25 - 1;
        uVar20 = uVar18 & 0xfffffffffffffffe;
        uVar25 = uVar25 - (uVar18 & 0xfffffffffffffffe);
        puVar19 = puVar15 + (ulong)uVar29 * 0x1c + -0x43;
        do {
          uVar20 = uVar20 - 2;
          *(char *)(puVar19 + 0x38) = (char)puVar19[0x1c];
          *(char *)(puVar19 + 0x1c) = (char)*puVar19;
          puVar19 = puVar19 + -0x38;
        } while (uVar20 != 0);
        if (uVar18 == (uVar18 & 0xfffffffffffffffe)) goto LAB_010867dc;
      }
      uVar18 = uVar25 + 1;
      puVar19 = puVar15 + uVar25 * 0x1c + -0x27;
      do {
        uVar18 = uVar18 - 1;
        *(char *)(puVar19 + 0x1c) = (char)*puVar19;
        puVar19 = puVar19 + -0x1c;
      } while (2 < uVar18);
    }
LAB_010867dc:
    *(undefined1 *)(puVar15 + 0x11) = 0;
    uVar16 = sqlite3SelectNew(param_5,0,*(undefined8 *)(lVar28 + -0x58),0,0,0,0,0x800,0);
    uVar13 = *(undefined8 *)(lVar28 + -0x88);
    uVar26 = *(undefined8 *)(lVar28 + -0x10);
    uVar5 = *(undefined8 *)(lVar28 + 8);
LAB_01086824:
    uVar16 = sqlite3SrcListAppendFromTerm(param_5,uVar13,0,0,lVar28 + -0x28,uVar16,uVar26,uVar5);
    *(undefined8 *)(lVar28 + -0x88) = uVar16;
    break;
  case 0x71:
  case 0x7f:
    *(undefined8 *)(lVar28 + 0x20) = 0;
    *(undefined4 *)(lVar28 + 0x28) = 0;
    break;
  case 0x73:
    lVar6 = sqlite3SrcListAppend(param_5,0,lVar28 + 8,0);
    if ((1 < *(byte *)((long)param_5 + 0x10c)) && (lVar6 != 0)) {
      sqlite3RenameTokenMap(param_5,*(undefined8 *)(lVar6 + 0x18),lVar28 + 8);
    }
    *(long *)(lVar28 + 8) = lVar6;
    break;
  case 0x74:
    lVar6 = sqlite3SrcListAppend(param_5,0,lVar28 + -0x28,lVar28 + 8);
    if ((1 < *(byte *)((long)param_5 + 0x10c)) && (lVar6 != 0)) {
      sqlite3RenameTokenMap(param_5,*(undefined8 *)(lVar6 + 0x18),lVar28 + 8);
    }
    *(long *)(lVar28 + -0x28) = lVar6;
    break;
  case 0x75:
    uVar16 = sqlite3SrcListAppend(param_5,0,lVar28 + 8,0);
    *(undefined8 *)(lVar28 + 8) = uVar16;
    break;
  case 0x76:
    uVar16 = sqlite3SrcListAppend(param_5,0,lVar28 + -0x28,lVar28 + 8);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0x77:
    lVar6 = sqlite3SrcListAppend(param_5,0,lVar28 + -0x58,lVar28 + -0x28);
    *(long *)(lVar28 + -0x58) = lVar6;
    if (lVar6 != 0) {
      uVar16 = sqlite3NameFromToken(*param_5,lVar28 + 8);
      *(undefined8 *)(*(long *)(lVar28 + -0x58) + 0x20) = uVar16;
    }
    break;
  case 0x78:
    lVar6 = sqlite3SrcListAppend(param_5,0,lVar28 + -0x28,0);
    *(long *)(lVar28 + -0x28) = lVar6;
    if (lVar6 != 0) {
      uVar16 = sqlite3NameFromToken(*param_5,lVar28 + 8);
      *(undefined8 *)(*(long *)(lVar28 + -0x28) + 0x20) = uVar16;
    }
    break;
  case 0x7a:
    uVar2 = sqlite3JoinType(param_5,lVar28 + -0x10,0,0);
    *(undefined4 *)(lVar28 + -0x10) = uVar2;
    break;
  case 0x7b:
    uVar2 = sqlite3JoinType(param_5,lVar28 + -0x28,lVar28 + -0x10,0);
    *(undefined4 *)(lVar28 + -0x28) = uVar2;
    break;
  case 0x7c:
    uVar2 = sqlite3JoinType(param_5,lVar28 + -0x40,lVar28 + -0x28,lVar28 + -0x10);
    *(undefined4 *)(lVar28 + -0x40) = uVar2;
    break;
  case 0x7d:
  case 0x91:
  case 0x98:
  case 0x9a:
  case 0xe1:
  case 0xf6:
  case 0x108:
  case 0x11b:
  case 0x14c:
    goto switchD_010845d8_caseD_7d;
  case 0x7e:
  case 0x83:
  case 0x90:
  case 0x92:
  case 0x97:
  case 0x99:
  case 0xa4:
  case 0xad:
  case 0xe2:
  case 0xe4:
  case 0xf7:
  case 0x107:
  case 0x11a:
    *(undefined8 *)(lVar28 + 0x20) = 0;
    break;
  case 0x80:
    *(undefined8 *)(lVar28 + -0x20) = *(undefined8 *)(lVar28 + 0x10);
    *(undefined8 *)(lVar28 + -0x28) = *(undefined8 *)(lVar28 + 8);
    break;
  case 0x81:
    *(undefined8 *)(lVar28 + -0x10) = 0;
    *(undefined4 *)(lVar28 + -8) = 1;
    break;
  case 0x82:
  case 0x150:
    *(undefined8 *)(lVar28 + -0x40) = *(undefined8 *)(lVar28 + -0x10);
    break;
  case 0x85:
  case 0x8f:
    goto switchD_010845d8_caseD_85;
  case 0x86:
    piVar8 = (int *)sqlite3ExprListAppend
                              (param_5,*(undefined8 *)(lVar28 + -0x58),
                               *(undefined8 *)(lVar28 + -0x28));
    *(int **)(lVar28 + -0x58) = piVar8;
    if (piVar8 == (int *)0x0) break;
    iVar4 = *(int *)(lVar28 + 8);
    pbVar14 = (byte *)(piVar8 + (long)*piVar8 * 6);
    iVar3 = 0;
    if (*(int *)(lVar28 + -0x10) != -1) {
      iVar3 = *(int *)(lVar28 + -0x10);
    }
    *pbVar14 = (byte)iVar3;
    goto joined_r0x01085284;
  case 0x87:
    piVar8 = (int *)sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar28 + -0x28));
    *(int **)(lVar28 + -0x28) = piVar8;
    if (piVar8 == (int *)0x0) break;
    iVar4 = *(int *)(lVar28 + 8);
    pbVar14 = (byte *)(piVar8 + (long)*piVar8 * 6);
    iVar3 = 0;
    if (*(int *)(lVar28 + -0x10) != -1) {
      iVar3 = *(int *)(lVar28 + -0x10);
    }
    *pbVar14 = (byte)iVar3;
joined_r0x01085284:
    if ((iVar4 != -1) && (pbVar14[1] = pbVar14[1] | 0x20, iVar3 != iVar4)) {
      *pbVar14 = (byte)iVar3 | 2;
    }
    break;
  case 0x88:
  case 0xd4:
  case 0xd7:
    *(undefined4 *)(lVar28 + 8) = 0;
    break;
  case 0x8a:
  case 0x8d:
    *(undefined4 *)(lVar28 + 0x20) = 0xffffffff;
    break;
  case 0x8b:
    *(undefined4 *)(lVar28 + -0x10) = 0;
    break;
  case 0x93:
    uVar16 = sqlite3PExpr(param_5,0x93,*(undefined8 *)(lVar28 + 8),0);
    *(undefined8 *)(lVar28 + -0x10) = uVar16;
    break;
  case 0x94:
    uVar16 = *(undefined8 *)(lVar28 + -0x28);
    uVar13 = *(undefined8 *)(lVar28 + 8);
    goto LAB_01086470;
  case 0x95:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    uVar13 = *(undefined8 *)(lVar28 + -0x28);
LAB_01086470:
    uVar16 = sqlite3PExpr(param_5,0x93,uVar16,uVar13);
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
    break;
  case 0x96:
    sqlite3SrcListIndexedBy(param_5,*(undefined8 *)(lVar28 + -0x28),lVar28 + -0x10);
    sqlite3DeleteFrom(param_5,*(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8));
    break;
  case 0x9b:
    sqlite3AddReturning(param_5,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x10) = 0;
    break;
  case 0x9c:
    sqlite3AddReturning(param_5,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x40) = *(undefined8 *)(lVar28 + -0x28);
    break;
  case 0x9d:
    sqlite3SrcListIndexedBy(param_5,*(undefined8 *)(lVar28 + -0x70),lVar28 + -0x58);
    if ((*(int **)(lVar28 + -0x28) != (int *)0x0) &&
       (*(int *)(*param_5 + 0x90) < **(int **)(lVar28 + -0x28))) {
      sqlite3ErrorMsg(param_5,"too many columns in %s","set list");
    }
    uVar16 = sqlite3SrcListAppendList
                       (param_5,*(undefined8 *)(lVar28 + -0x70),*(undefined8 *)(lVar28 + -0x10));
    *(undefined8 *)(lVar28 + -0x70) = uVar16;
    sqlite3Update(param_5,uVar16,*(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8),
                  *(undefined4 *)(lVar28 + -0x88),0);
    break;
  case 0x9e:
    uVar16 = sqlite3ExprListAppend
                       (param_5,*(undefined8 *)(lVar28 + -0x58),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    sqlite3ExprListSetName(param_5,uVar16,lVar28 + -0x28,1);
    break;
  case 0x9f:
    uVar16 = sqlite3ExprListAppendVector
                       (param_5,*(undefined8 *)(lVar28 + -0x88),*(undefined8 *)(lVar28 + -0x40),
                        *(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x88) = uVar16;
    break;
  case 0xa0:
    uVar16 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar28 + 8));
    sqlite3ExprListSetName(param_5,uVar16,lVar28 + -0x28,1);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xa1:
    uVar16 = sqlite3ExprListAppendVector
                       (param_5,0,*(undefined8 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    break;
  case 0xa2:
    uVar2 = *(undefined4 *)(lVar28 + -0x70);
    uVar16 = *(undefined8 *)(lVar28 + -0x40);
    uVar13 = *(undefined8 *)(lVar28 + -0x10);
    uVar26 = *(undefined8 *)(lVar28 + -0x28);
    uVar5 = *(undefined8 *)(lVar28 + 8);
    goto LAB_010863a8;
  case 0xa3:
    uVar2 = *(undefined4 *)(lVar28 + -0x88);
    uVar16 = *(undefined8 *)(lVar28 + -0x58);
    uVar26 = *(undefined8 *)(lVar28 + -0x40);
    uVar13 = 0;
    uVar5 = 0;
LAB_010863a8:
    sqlite3Insert(param_5,uVar16,uVar13,uVar26,uVar2,uVar5);
    break;
  case 0xa5:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    *(undefined8 *)(lVar28 + -0x10) = 0;
    goto LAB_01085f70;
  case 0xa6:
    uVar16 = sqlite3UpsertNew(*param_5,*(undefined8 *)(lVar28 + -0xb8),
                              *(undefined8 *)(lVar28 + -0x88),*(undefined8 *)(lVar28 + -0x28),
                              *(undefined8 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x100) = uVar16;
    break;
  case 0xa7:
    uVar16 = sqlite3UpsertNew(*param_5,*(undefined8 *)(lVar28 + -0x70),
                              *(undefined8 *)(lVar28 + -0x40),0,0,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0xb8) = uVar16;
    break;
  case 0xa8:
    uVar16 = sqlite3UpsertNew(*param_5,0,0,0,0,0);
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    break;
  case 0xa9:
    uVar16 = sqlite3UpsertNew(*param_5,0,0,*(undefined8 *)(lVar28 + -0x28),
                              *(undefined8 *)(lVar28 + -0x10),0);
    *(undefined8 *)(lVar28 + -0xa0) = uVar16;
    break;
  case 0xaa:
    uVar16 = *(undefined8 *)(lVar28 + 8);
LAB_01085f70:
    sqlite3AddReturning(param_5,uVar16);
    break;
  case 0xae:
  case 0xb1:
  case 0xe9:
  case 0xee:
    *(undefined8 *)(lVar28 + -0x28) = *(undefined8 *)(lVar28 + -0x10);
    break;
  case 0xaf:
    uVar16 = sqlite3IdListAppend(param_5,*(undefined8 *)(lVar28 + -0x28),lVar28 + 8);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xb0:
    uVar16 = sqlite3IdListAppend(param_5,0,lVar28 + 8);
    *(undefined8 *)(lVar28 + 8) = uVar16;
    break;
  case 0xb2:
  case 0xb3:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    uVar13 = *(undefined8 *)(lVar28 + 0x10);
    uVar10 = 0x3b;
    goto LAB_01084730;
  case 0xb4:
    uVar16 = sqlite3ExprAlloc(*param_5,0x3b,lVar28 + -0x28,1);
    uVar13 = sqlite3ExprAlloc(*param_5,0x3b,lVar28 + 8,1);
    if (1 < *(byte *)((long)param_5 + 0x10c)) {
      sqlite3RenameTokenMap(param_5,uVar13,lVar28 + 8);
      sqlite3RenameTokenMap(param_5,uVar16,lVar28 + -0x28);
    }
    uVar16 = sqlite3PExpr(param_5,0x8c,uVar16,uVar13);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xb5:
    uVar16 = sqlite3ExprAlloc(*param_5,0x3b,lVar28 + -0x58,1);
    uVar13 = sqlite3ExprAlloc(*param_5,0x3b,lVar28 + -0x28,1);
    uVar26 = sqlite3ExprAlloc(*param_5,0x3b,lVar28 + 8,1);
    uVar5 = sqlite3PExpr(param_5,0x8c,uVar13,uVar26);
    if (1 < *(byte *)((long)param_5 + 0x10c)) {
      sqlite3RenameTokenMap(param_5,uVar26,lVar28 + 8);
      sqlite3RenameTokenMap(param_5,uVar13,lVar28 + -0x28);
    }
    uVar16 = sqlite3PExpr(param_5,0x8c,uVar16,uVar5);
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    break;
  case 0xb6:
  case 0xb7:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    uVar13 = *(undefined8 *)(lVar28 + 0x10);
    uVar10 = *(undefined2 *)(lVar28 + 2);
LAB_01084730:
    uVar16 = tokenExpr(param_5,uVar10,uVar16,uVar13);
    *(undefined8 *)(lVar28 + 8) = uVar16;
    break;
  case 0xb8:
    uVar16 = sqlite3ExprAlloc(*param_5,0x9a,lVar28 + 8,1);
    *(undefined8 *)(lVar28 + 8) = uVar16;
    break;
  case 0xb9:
    plVar24 = (long *)(lVar28 + 8);
    pcVar11 = (char *)*plVar24;
    if ((*pcVar11 == '#') && (0xfffffff5 < (byte)pcVar11[1] - 0x3a)) {
      uStack_88 = *(undefined8 *)(lVar28 + 0x10);
      local_90 = *plVar24;
      if (*(char *)((long)param_5 + 0x1e) == '\0') {
        sqlite3ErrorMsg(param_5,"near \"%T\": syntax error",&local_90);
        *plVar24 = 0;
      }
      else {
        lVar6 = sqlite3PExpr(param_5,0xaf,0,0);
        *plVar24 = lVar6;
        if (lVar6 != 0) {
          sqlite3GetInt32(local_90 + 1,lVar6 + 0x2c);
        }
      }
    }
    else {
      uVar2 = *(undefined4 *)(lVar28 + 0x10);
      uVar16 = tokenExpr(param_5,0x9b,pcVar11,*(undefined8 *)(lVar28 + 0x10));
      *(undefined8 *)(lVar28 + 8) = uVar16;
      sqlite3ExprAssignVarNumber(param_5,uVar16,uVar2);
    }
    break;
  case 0xba:
    uVar16 = sqlite3ExprAddCollateToken(param_5,*(undefined8 *)(lVar28 + -0x28),lVar28 + 8,1);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xbb:
    uVar16 = sqlite3ExprAlloc(*param_5,0x24,lVar28 + -0x10,1);
    *(undefined8 *)(lVar28 + -0x70) = uVar16;
    sqlite3ExprAttachSubtrees(*param_5,uVar16,*(undefined8 *)(lVar28 + -0x40),0);
    break;
  case 0xbc:
    uVar16 = sqlite3ExprFunction(param_5,*(undefined8 *)(lVar28 + -0x10),lVar28 + -0x58,
                                 *(undefined4 *)(lVar28 + -0x28));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    break;
  case 0xbd:
    uVar16 = sqlite3ExprFunction(param_5,0,lVar28 + -0x40,0);
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
    break;
  case 0xbe:
    uVar16 = sqlite3ExprFunction(param_5,*(undefined8 *)(lVar28 + -0x28),lVar28 + -0x70,
                                 *(undefined4 *)(lVar28 + -0x40));
    sqlite3WindowAttach(param_5,uVar16,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x70) = uVar16;
    break;
  case 0xbf:
    uVar16 = sqlite3ExprFunction(param_5,0,lVar28 + -0x58,0);
    sqlite3WindowAttach(param_5,uVar16,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    break;
  case 0xc0:
    uVar16 = sqlite3ExprFunction(param_5,0,lVar28 + 8,0);
    *(undefined8 *)(lVar28 + 8) = uVar16;
    break;
  case 0xc1:
    piVar8 = (int *)sqlite3ExprListAppend
                              (param_5,*(undefined8 *)(lVar28 + -0x40),
                               *(undefined8 *)(lVar28 + -0x10));
    lVar6 = sqlite3PExpr(param_5,0xb0,0,0);
    *(long *)(lVar28 + -0x58) = lVar6;
    if (lVar6 == 0) {
      if (piVar8 != (int *)0x0) {
        exprListDeleteNN(*param_5,piVar8);
      }
    }
    else {
      *(int **)(lVar6 + 0x20) = piVar8;
      if (*piVar8 != 0) {
        *(uint *)(*(long *)(lVar28 + -0x58) + 4) =
             *(uint *)(*(long *)(lVar28 + -0x58) + 4) |
             *(uint *)(*(long *)(piVar8 + 2) + 4) & 0x200104;
      }
    }
    break;
  case 0xc2:
    uVar16 = sqlite3ExprAnd(param_5,*(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xc3:
  case 0xc4:
  case 0xc5:
  case 0xc6:
  case 199:
  case 200:
  case 0xc9:
    uVar10 = *(undefined2 *)(lVar28 + -0x16);
    uVar16 = *(undefined8 *)(lVar28 + -0x28);
    uVar13 = *(undefined8 *)(lVar28 + 8);
    goto LAB_01084604;
  case 0xca:
    *(undefined8 *)(lVar28 + -8) = *(undefined8 *)(lVar28 + 0x10);
    *(undefined8 *)(lVar28 + -0x10) = *(undefined8 *)(lVar28 + 8);
    *(uint *)(lVar28 + -8) = *(uint *)(lVar28 + -8) | 0x80000000;
    break;
  case 0xcb:
    uVar29 = *(uint *)(lVar28 + -8);
    *(uint *)(lVar28 + -8) = uVar29 & 0x7fffffff;
    uVar16 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar28 + 8));
    uVar16 = sqlite3ExprListAppend(param_5,uVar16,*(undefined8 *)(lVar28 + -0x28));
    lVar6 = sqlite3ExprFunction(param_5,uVar16,lVar28 + -0x10,0);
    *(long *)(lVar28 + -0x28) = lVar6;
    if ((int)uVar29 < 0) {
      lVar6 = sqlite3PExpr(param_5,0x13,lVar6,0);
      *(long *)(lVar28 + -0x28) = lVar6;
    }
    goto LAB_010861f0;
  case 0xcc:
    uVar29 = *(uint *)(lVar28 + -0x38);
    *(uint *)(lVar28 + -0x38) = uVar29 & 0x7fffffff;
    uVar16 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar28 + -0x28));
    uVar16 = sqlite3ExprListAppend(param_5,uVar16,*(undefined8 *)(lVar28 + -0x58));
    uVar16 = sqlite3ExprListAppend(param_5,uVar16,*(undefined8 *)(lVar28 + 8));
    lVar6 = sqlite3ExprFunction(param_5,uVar16,lVar28 + -0x40,0);
    *(long *)(lVar28 + -0x58) = lVar6;
    if ((int)uVar29 < 0) {
      lVar6 = sqlite3PExpr(param_5,0x13,lVar6,0);
      *(long *)(lVar28 + -0x58) = lVar6;
    }
LAB_010861f0:
    if (lVar6 != 0) {
      *(uint *)(lVar6 + 4) = *(uint *)(lVar6 + 4) | 0x80;
    }
    break;
  case 0xcd:
    uVar10 = *(undefined2 *)(lVar28 + 2);
    uVar16 = *(undefined8 *)(lVar28 + -0x10);
    goto LAB_01085904;
  case 0xce:
    uVar16 = *(undefined8 *)(lVar28 + -0x28);
    uVar10 = 0x33;
    uVar13 = 0;
LAB_01084604:
    uVar16 = sqlite3PExpr(param_5,uVar10,uVar16,uVar13);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xcf:
    uVar16 = sqlite3PExpr(param_5,0x2d,*(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    binaryToUnaryIfNull(param_5,*(undefined8 *)(lVar28 + 8),uVar16,0x32);
    break;
  case 0xd0:
    uVar16 = sqlite3PExpr(param_5,0xaa,*(undefined8 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
    binaryToUnaryIfNull(param_5,*(undefined8 *)(lVar28 + 8),uVar16,0x33);
    break;
  case 0xd1:
  case 0xd2:
    uVar10 = *(undefined2 *)(lVar28 + -0x16);
    uVar16 = *(undefined8 *)(lVar28 + 8);
    goto LAB_01085904;
  case 0xd3:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    uVar10 = 0xac;
    if (*(short *)(lVar28 + -0x16) == 0x6a) {
      uVar10 = 0xad;
    }
LAB_01085904:
    uVar16 = sqlite3PExpr(param_5,uVar10,uVar16,0);
    *(undefined8 *)(lVar28 + -0x10) = uVar16;
    break;
  case 0xd6:
    uVar16 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar28 + -0x28));
    lVar6 = sqlite3ExprListAppend(param_5,uVar16,*(undefined8 *)(lVar28 + 8));
    lVar23 = sqlite3PExpr(param_5,0x30,*(undefined8 *)(lVar28 + -0x58),0);
    *(long *)(lVar28 + -0x58) = lVar23;
    if (lVar23 == 0) {
      if (lVar6 != 0) {
        exprListDeleteNN(*param_5,lVar6);
      }
    }
    else {
      *(long *)(lVar23 + 0x20) = lVar6;
    }
    if (*(int *)(lVar28 + -0x40) == 0) break;
    uVar16 = *(undefined8 *)(lVar28 + -0x58);
    goto LAB_01086ac8;
  case 0xd9:
    piVar8 = *(int **)(lVar28 + -0x10);
    if (piVar8 == (int *)0x0) {
      sqlite3ExprUnmapAndDelete(param_5,*(undefined8 *)(lVar28 + -0x58));
      pcVar11 = "0";
      if (*(int *)(lVar28 + -0x40) != 0) {
        pcVar11 = "1";
      }
      uVar16 = sqlite3Expr(*param_5,0x9a,pcVar11);
      *(undefined8 *)(lVar28 + -0x58) = uVar16;
      break;
    }
    if (*piVar8 == 1) {
      uVar16 = *(undefined8 *)(piVar8 + 2);
      iVar3 = sqlite3ExprIsConstant(uVar16);
      if ((iVar3 == 0) || (**(char **)(lVar28 + -0x58) == -0x50)) goto LAB_01085d90;
      *(undefined8 *)(*(long *)(lVar28 + -0x10) + 8) = 0;
      if (*(long *)(lVar28 + -0x10) != 0) {
        exprListDeleteNN(*param_5);
      }
      uVar16 = sqlite3PExpr(param_5,0xad,uVar16,0);
      uVar16 = sqlite3PExpr(param_5,0x35,*(undefined8 *)(lVar28 + -0x58),uVar16);
      *(undefined8 *)(lVar28 + -0x58) = uVar16;
    }
    else {
LAB_01085d90:
      lVar6 = sqlite3PExpr(param_5,0x31,*(undefined8 *)(lVar28 + -0x58),0);
      *(long *)(lVar28 + -0x58) = lVar6;
      if (lVar6 == 0) {
        if (*(long *)(lVar28 + -0x10) != 0) {
          exprListDeleteNN(*param_5);
        }
      }
      else if (**(char **)(lVar6 + 0x10) == -0x50) {
        lVar6 = sqlite3ExprListToValues
                          (param_5,**(undefined4 **)(*(char **)(lVar6 + 0x10) + 0x20),
                           *(undefined8 *)(lVar28 + -0x10));
        if (lVar6 != 0) {
          parserDoubleLinkSelect(param_5,lVar6);
          sqlite3PExprAddSelect(param_5,*(undefined8 *)(lVar28 + -0x58),lVar6);
        }
      }
      else {
        *(undefined8 *)(lVar6 + 0x20) = *(undefined8 *)(lVar28 + -0x10);
        sqlite3ExprSetHeightAndFlags(param_5,*(undefined8 *)(lVar28 + -0x58));
      }
    }
    iVar3 = *(int *)(lVar28 + -0x40);
    goto joined_r0x010858b0;
  case 0xda:
    uVar16 = sqlite3PExpr(param_5,0x89,0,0);
    uVar13 = *(undefined8 *)(lVar28 + -0x10);
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    goto LAB_01086088;
  case 0xdb:
    uVar16 = sqlite3PExpr(param_5,0x31,*(undefined8 *)(lVar28 + -0x58),0);
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    sqlite3PExprAddSelect(param_5,uVar16,*(undefined8 *)(lVar28 + -0x10));
    iVar3 = *(int *)(lVar28 + -0x40);
joined_r0x010858b0:
    if (iVar3 == 0) break;
    uVar16 = *(undefined8 *)(lVar28 + -0x58);
    goto LAB_01086ac8;
  case 0xdc:
    piVar8 = (int *)sqlite3SrcListAppend(param_5,0,lVar28 + -0x28,lVar28 + -0x10);
    lVar6 = sqlite3SelectNew(param_5,0,piVar8,0,0,0,0,0,0);
    if (*(long *)(lVar28 + 8) != 0) {
      if ((piVar8 == (int *)0x0) || (lVar6 == 0)) {
        exprListDeleteNN(*param_5);
      }
      else {
        iVar3 = *piVar8;
        uVar1 = *(ushort *)((long)piVar8 + (long)iVar3 * 0x70 + -0x2b);
        *(long *)(piVar8 + (long)iVar3 * 0x1c + -2) = *(long *)(lVar28 + 8);
        *(ushort *)((long)piVar8 + (long)iVar3 * 0x70 + -0x2b) = uVar1 | 4;
      }
    }
    uVar16 = sqlite3PExpr(param_5,0x31,*(undefined8 *)(lVar28 + -0x58),0);
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    sqlite3PExprAddSelect(param_5,uVar16,lVar6);
    if (*(int *)(lVar28 + -0x40) == 0) break;
    uVar16 = *(undefined8 *)(lVar28 + -0x58);
LAB_01086ac8:
    puVar9 = (undefined1 *)sqlite3PExpr(param_5,0x13,uVar16,0);
LAB_01086ad4:
    *(undefined1 **)(lVar28 + -0x58) = puVar9;
    break;
  case 0xdd:
    uVar16 = sqlite3PExpr(param_5,0x14,0,0);
    uVar13 = *(undefined8 *)(lVar28 + -0x10);
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
LAB_01086088:
    sqlite3PExprAddSelect(param_5,uVar16,uVar13);
    break;
  case 0xde:
    lVar6 = sqlite3PExpr(param_5,0x9c,*(undefined8 *)(lVar28 + -0x40),0);
    *(long *)(lVar28 + -0x58) = lVar6;
    if (lVar6 == 0) {
      if (*(long *)(lVar28 + -0x28) != 0) {
        exprListDeleteNN(*param_5);
      }
      if (*(long *)(lVar28 + -0x10) != 0) {
        sqlite3ExprDeleteNN(*param_5);
      }
    }
    else {
      uVar16 = *(undefined8 *)(lVar28 + -0x28);
      if (*(long *)(lVar28 + -0x10) != 0) {
        uVar16 = sqlite3ExprListAppend(param_5);
        lVar6 = *(long *)(lVar28 + -0x58);
      }
      *(undefined8 *)(lVar6 + 0x20) = uVar16;
      sqlite3ExprSetHeightAndFlags(param_5,*(undefined8 *)(lVar28 + -0x58));
    }
    break;
  case 0xdf:
    uVar16 = sqlite3ExprListAppend
                       (param_5,*(undefined8 *)(lVar28 + -0x58),*(undefined8 *)(lVar28 + -0x28));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    uVar16 = sqlite3ExprListAppend(param_5,uVar16,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    break;
  case 0xe0:
    uVar16 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar28 + -0x28));
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
    uVar16 = sqlite3ExprListAppend(param_5,uVar16,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x40) = uVar16;
    break;
  case 0xe6:
    uVar16 = sqlite3ExprListAppend
                       (param_5,*(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xe7:
    uVar16 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + 8) = uVar16;
    break;
  case 0xea:
    uVar16 = sqlite3SrcListAppend(param_5,0,lVar28 + -0x58,0);
    sqlite3CreateIndex(param_5,lVar28 + -0xa0,lVar28 + -0x88,uVar16,*(undefined8 *)(lVar28 + -0x28),
                       *(undefined4 *)(lVar28 + -0xe8),lVar28 + -0x100,*(undefined8 *)(lVar28 + 8),
                       in_stack_ffffffffffffff50 & 0xffffffff00000000,
                       *(undefined4 *)(lVar28 + -0xb8),0);
    if ((1 < *(byte *)((long)param_5 + 0x10c)) && ((undefined8 *)param_5[0x28] != (undefined8 *)0x0)
       ) {
      sqlite3RenameTokenMap(param_5,*(undefined8 *)param_5[0x28],lVar28 + -0x58);
    }
    break;
  case 0xeb:
  case 0x115:
    *(undefined4 *)(lVar28 + 8) = 2;
    break;
  case 0xec:
    *(undefined4 *)(lVar28 + 0x20) = 0;
    break;
  case 0xef:
    uVar16 = parserAddExprIdListTerm
                       (param_5,*(undefined8 *)(lVar28 + -0x58),lVar28 + -0x28,
                        *(undefined4 *)(lVar28 + -0x10),*(undefined4 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
    break;
  case 0xf0:
    uVar16 = parserAddExprIdListTerm
                       (param_5,0,lVar28 + -0x28,*(undefined4 *)(lVar28 + -0x10),
                        *(undefined4 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0xf3:
    sqlite3DropIndex(param_5,*(undefined8 *)(lVar28 + 8),*(undefined4 *)(lVar28 + -0x10));
    break;
  case 0xf4:
    sqlite3Vacuum(param_5,0,*(undefined8 *)(lVar28 + 8));
    break;
  case 0xf5:
    sqlite3Vacuum(param_5,lVar28 + -0x10,*(undefined8 *)(lVar28 + 8));
    break;
  case 0xf8:
    lVar12 = lVar28 + -0x10;
    lVar23 = lVar28 + 8;
    lVar6 = 0;
    goto LAB_01085fdc;
  case 0xf9:
    lVar12 = lVar28 + -0x40;
    lVar23 = lVar28 + -0x28;
    lVar6 = lVar28 + 8;
    goto LAB_01085fdc;
  case 0xfa:
    lVar12 = lVar28 + -0x58;
    lVar23 = lVar28 + -0x40;
    lVar6 = lVar28 + -0x10;
LAB_01085fdc:
    sqlite3Pragma(param_5,lVar12,lVar23,lVar6,0);
    break;
  case 0xfb:
    lVar23 = lVar28 + -0x40;
    lVar12 = lVar28 + -0x28;
    lVar6 = lVar28 + 8;
    goto LAB_01086010;
  case 0xfc:
    lVar23 = lVar28 + -0x58;
    lVar12 = lVar28 + -0x40;
    lVar6 = lVar28 + -0x10;
LAB_01086010:
    sqlite3Pragma(param_5,lVar23,lVar12,lVar6,1);
    break;
  case 0xff:
    local_90 = *(long *)(lVar28 + -0x40);
    uStack_88 = CONCAT44(uStack_88._4_4_,
                         *(int *)(lVar28 + 0x10) + (*(int *)(lVar28 + 8) - (int)local_90));
    sqlite3FinishTrigger(param_5,*(undefined8 *)(lVar28 + -0x10),&local_90);
    break;
  case 0x100:
    puVar22 = (undefined8 *)(lVar28 + -0xe8);
    sqlite3BeginTrigger(param_5,lVar28 + -0xa0,lVar28 + -0x88,*(undefined4 *)(lVar28 + -0x70),
                        *(undefined4 *)(lVar28 + -0x58),*(undefined8 *)(lVar28 + -0x50),
                        *(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8),
                        CONCAT44(uVar29,*(undefined4 *)puVar22),*(undefined4 *)(lVar28 + -0xb8));
    if (*(int *)(lVar28 + -0x80) == 0) {
      *(undefined8 *)(lVar28 + -0xe0) = *(undefined8 *)(lVar28 + -0x98);
      *puVar22 = *(undefined8 *)(lVar28 + -0xa0);
    }
    else {
      *(undefined8 *)(lVar28 + -0xe0) = *(undefined8 *)(lVar28 + -0x80);
      *puVar22 = *(undefined8 *)(lVar28 + -0x88);
    }
    break;
  case 0x101:
    *(uint *)(lVar28 + 8) = (uint)*(ushort *)(lVar28 + 2);
    break;
  case 0x102:
    *(undefined4 *)(lVar28 + -0x10) = 0x41;
    break;
  case 0x103:
    *(undefined4 *)(lVar28 + 0x20) = 0x21;
    break;
  case 0x104:
  case 0x105:
    *(undefined8 *)(lVar28 + 0x10) = 0;
    *(uint *)(lVar28 + 8) = (uint)*(ushort *)(lVar28 + 2);
    break;
  case 0x106:
    *(undefined4 *)(lVar28 + -0x28) = 0x80;
    *(undefined8 *)(lVar28 + -0x20) = *(undefined8 *)(lVar28 + 8);
    break;
  case 0x109:
    uVar16 = *(undefined8 *)(lVar28 + -0x10);
    *(undefined8 *)(*(long *)(*(long *)(lVar28 + -0x28) + 0x58) + 0x50) = uVar16;
    *(undefined8 *)(*(long *)(lVar28 + -0x28) + 0x58) = uVar16;
    break;
  case 0x10a:
    *(long *)(*(long *)(lVar28 + -0x10) + 0x58) = *(long *)(lVar28 + -0x10);
    break;
  case 0x10b:
    pcVar11 = 
    "qualified table names are not allowed on INSERT, UPDATE, and DELETE statements within triggers"
    ;
    *(undefined8 *)(lVar28 + -0x20) = *(undefined8 *)(lVar28 + 0x10);
    *(undefined8 *)(lVar28 + -0x28) = *(undefined8 *)(lVar28 + 8);
    goto LAB_0108575c;
  case 0x10c:
    pcVar11 = "the INDEXED BY clause is not allowed on UPDATE or DELETE statements within triggers";
    goto LAB_0108575c;
  case 0x10d:
    pcVar11 = "the NOT INDEXED clause is not allowed on UPDATE or DELETE statements within triggers"
    ;
LAB_0108575c:
    sqlite3ErrorMsg(param_5,pcVar11);
    break;
  case 0x10e:
    uVar16 = sqlite3TriggerUpdateStep
                       (param_5,lVar28 + -0x88,*(undefined8 *)(lVar28 + -0x28),
                        *(undefined8 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + -0x10),
                        *(undefined4 *)(lVar28 + -0xa0),*(undefined8 *)(lVar28 + -0xb8),
                        *(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0xb8) = uVar16;
    break;
  case 0x10f:
    uVar16 = sqlite3TriggerInsertStep
                       (param_5,lVar28 + -0x58,*(undefined8 *)(lVar28 + -0x40),
                        *(undefined8 *)(lVar28 + -0x28),*(undefined4 *)(lVar28 + -0x88),
                        *(undefined8 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + -0xa0),
                        *(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0xa0) = uVar16;
    break;
  case 0x110:
    uVar16 = sqlite3TriggerDeleteStep
                       (param_5,lVar28 + -0x40,*(undefined8 *)(lVar28 + -0x10),
                        *(undefined8 *)(lVar28 + -0x70),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x70) = uVar16;
    break;
  case 0x111:
    uVar16 = sqlite3TriggerSelectStep
                       (*param_5,*(undefined8 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + -0x28),
                        *(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0x112:
    lVar6 = sqlite3PExpr(param_5,0x47,0,0);
    *(long *)(lVar28 + -0x40) = lVar6;
    if (lVar6 != 0) {
      *(undefined1 *)(lVar6 + 1) = 4;
    }
    break;
  case 0x113:
    lVar6 = sqlite3ExprAlloc(*param_5,0x47,lVar28 + -0x10,1);
    *(long *)(lVar28 + -0x70) = lVar6;
    if (lVar6 != 0) {
      *(char *)(lVar6 + 1) = (char)*(undefined4 *)(lVar28 + -0x40);
    }
    break;
  case 0x114:
    *(undefined4 *)(lVar28 + 8) = 1;
    break;
  case 0x116:
    *(undefined4 *)(lVar28 + 8) = 3;
    break;
  case 0x117:
    sqlite3DropTrigger(param_5,*(undefined8 *)(lVar28 + 8),*(undefined4 *)(lVar28 + -0x10));
    break;
  case 0x118:
    codeAttach(param_5,0x18,sqlite3Attach_attach_func,*(undefined8 *)(lVar28 + -0x40),
               *(undefined8 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + -0x10),
               *(undefined8 *)(lVar28 + 8));
    break;
  case 0x119:
    codeAttach(param_5,0x19,sqlite3Detach_detach_func,*(undefined8 *)(lVar28 + 8),0,0,
               *(undefined8 *)(lVar28 + 8));
    break;
  case 0x11c:
    sqlite3Reindex(param_5,0,0);
    break;
  case 0x11d:
    sqlite3Reindex(param_5,lVar28 + -0x10,lVar28 + 8);
    break;
  case 0x11e:
    sqlite3Analyze(param_5,0,0);
    break;
  case 0x11f:
    sqlite3Analyze(param_5,lVar28 + -0x10,lVar28 + 8);
    break;
  case 0x120:
    sqlite3AlterRenameTable(param_5,*(undefined8 *)(lVar28 + -0x40),lVar28 + 8);
    break;
  case 0x121:
    *(int *)(lVar28 + -8) = (int)param_5[0x20] + ((int)param_5[0x1f] - *(int *)(lVar28 + -0x10));
    sqlite3AlterFinishAddColumn(param_5);
    break;
  case 0x122:
    sqlite3AlterDropColumn(param_5,*(undefined8 *)(lVar28 + -0x40),lVar28 + 8);
    break;
  case 0x123:
    lVar6 = *param_5;
    *(char *)((long)param_5 + 0x24) = *(char *)((long)param_5 + 0x24) + '\x01';
    *(undefined2 *)(lVar6 + 0x19c) = 0;
    *(int *)(lVar6 + 0x198) = *(int *)(lVar6 + 0x198) + 1;
    sqlite3AlterBeginAddColumn(param_5,*(undefined8 *)(lVar28 + 8));
    break;
  case 0x124:
    sqlite3AlterRenameColumn(param_5,*(undefined8 *)(lVar28 + -0x70),lVar28 + -0x28,lVar28 + 8);
    break;
  case 0x125:
    sqlite3VtabFinishParse(param_5,0);
    break;
  case 0x126:
    sqlite3VtabFinishParse(param_5,lVar28 + 8);
    break;
  case 0x127:
    sqlite3VtabBeginParse
              (param_5,lVar28 + -0x40,lVar28 + -0x28,lVar28 + 8,*(undefined4 *)(lVar28 + -0x58));
    break;
  case 0x128:
    sqlite3VtabArgInit(param_5);
    break;
  case 0x129:
  case 0x12a:
  case 299:
    if (param_5[0x2b] == 0) {
      param_5[0x2b] = *(long *)(lVar28 + 8);
      *(undefined4 *)(param_5 + 0x2c) = *(undefined4 *)(lVar28 + 0x10);
    }
    else {
      *(int *)(param_5 + 0x2c) =
           ((int)*(long *)(lVar28 + 8) + *(int *)(lVar28 + 0x10)) - (int)param_5[0x2b];
    }
    break;
  case 300:
  case 0x12d:
    sqlite3WithPush(param_5,*(undefined8 *)(lVar28 + 8),1);
    break;
  case 0x12e:
    *(undefined1 *)(lVar28 + 8) = 1;
    break;
  case 0x12f:
    *(undefined1 *)(lVar28 + -0x10) = 0;
    break;
  case 0x130:
    *(undefined1 *)(lVar28 + -0x28) = 2;
    break;
  case 0x131:
    uVar16 = sqlite3CteNew(param_5,lVar28 + -0x70,*(undefined8 *)(lVar28 + -0x58),
                           *(undefined8 *)(lVar28 + -0x10),*(undefined1 *)(lVar28 + -0x40));
    *(undefined8 *)(lVar28 + -0x70) = uVar16;
    break;
  case 0x132:
    uVar16 = sqlite3WithAdd(param_5,0,*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + 8) = uVar16;
    break;
  case 0x133:
    uVar16 = sqlite3WithAdd(param_5,*(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0x135:
    sqlite3WindowChain(param_5,*(undefined8 *)(lVar28 + 8),*(undefined8 *)(lVar28 + -0x28));
    *(undefined8 *)(*(long *)(lVar28 + 8) + 0x40) = *(undefined8 *)(lVar28 + -0x28);
    goto switchD_010845d8_caseD_85;
  case 0x136:
    uVar16 = 0;
    if (*(long *)(lVar28 + -0x10) != 0) {
      puVar27 = *(____const_u8 *)(lVar28 + -0x58);
      if (puVar27 == (____const_u8)0x0) {
        puVar7 = (____u8)0x0;
      }
      else {
        uVar25 = (ulong)*(uint *)(lVar28 + -0x50);
        puVar7 = (____u8)sqlite3DbMallocRawNN(*param_5,uVar25 + 1);
        if (puVar7 != (____u8)0x0) {
          memcpyFast(puVar7,puVar27,uVar25);
          puVar7[uVar25] = 0;
        }
      }
      **(undefined8 **)(lVar28 + -0x10) = puVar7;
      goto switchD_010845d8_caseD_152;
    }
    goto LAB_010869f8;
  case 0x137:
    uVar26 = *(undefined8 *)(lVar28 + 8);
    uVar16 = *(undefined8 *)(lVar28 + -0x28);
    uVar13 = *(undefined8 *)(lVar28 + -0x10);
    lVar6 = 0;
    goto LAB_01085bdc;
  case 0x138:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    sqlite3WindowAssemble
              (param_5,uVar16,*(undefined8 *)(lVar28 + -0x28),*(undefined8 *)(lVar28 + -0x10),
               lVar28 + -0x70);
    *(undefined8 *)(lVar28 + -0x70) = uVar16;
    break;
  case 0x139:
    lVar23 = *(long *)(lVar28 + 8);
    lVar6 = *(long *)(lVar28 + -0x10);
    if (lVar23 == 0) {
      if (lVar6 != 0) {
        exprListDeleteNN(*param_5);
      }
      *(undefined8 *)(lVar28 + -0x40) = 0;
    }
    else {
      *(undefined8 *)(lVar23 + 0x10) = 0;
      *(long *)(lVar23 + 0x18) = lVar6;
      *(long *)(lVar28 + -0x40) = lVar23;
    }
    break;
  case 0x13a:
    uVar26 = *(undefined8 *)(lVar28 + 8);
    uVar13 = *(undefined8 *)(lVar28 + -0x10);
    lVar6 = lVar28 + -0x58;
    uVar16 = 0;
LAB_01085bdc:
    sqlite3WindowAssemble(param_5,uVar26,uVar16,uVar13,lVar6);
    *(undefined8 *)(lVar28 + -0x58) = uVar26;
    break;
  case 0x13c:
    uVar16 = *(undefined8 *)(lVar28 + 8);
    sqlite3WindowAssemble(param_5,uVar16,0,0,lVar28 + -0x10);
    *(undefined8 *)(lVar28 + -0x10) = uVar16;
    break;
  case 0x13d:
    uVar16 = sqlite3WindowAlloc(param_5,0,0x5a,0,0x55,0,0);
    *(undefined8 *)(lVar28 + 0x20) = uVar16;
    break;
  case 0x13e:
    uVar16 = sqlite3WindowAlloc(param_5,*(undefined4 *)(lVar28 + -0x28),
                                *(undefined4 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + -8),0x55,0,
                                *(undefined1 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x28) = uVar16;
    break;
  case 0x13f:
    uVar16 = sqlite3WindowAlloc(param_5,*(undefined4 *)(lVar28 + -0x70),
                                *(undefined4 *)(lVar28 + -0x40),*(undefined8 *)(lVar28 + -0x38),
                                *(undefined4 *)(lVar28 + -0x10),*(undefined8 *)(lVar28 + -8),
                                *(undefined1 *)(lVar28 + 8));
    *(undefined8 *)(lVar28 + -0x70) = uVar16;
    break;
  case 0x142:
  case 0x144:
  case 0x146:
    *(ulong *)(lVar28 + -0x10) = (ulong)*(ushort *)(lVar28 + -0x16);
    *(undefined8 *)(lVar28 + -8) = 0;
    break;
  case 0x145:
    uVar16 = *(undefined8 *)(lVar28 + -0x10);
    *(ulong *)(lVar28 + -0x10) = (ulong)*(ushort *)(lVar28 + 2);
    *(undefined8 *)(lVar28 + -8) = uVar16;
    break;
  case 0x147:
    *(undefined1 *)(lVar28 + 0x20) = 0;
    break;
  case 0x148:
    *(undefined1 *)(lVar28 + -0x10) = *(undefined1 *)(lVar28 + 8);
    break;
  case 0x149:
  case 0x14a:
    *(undefined1 *)(lVar28 + -0x10) = *(undefined1 *)(lVar28 + -0x16);
    break;
  case 0x14b:
    *(undefined1 *)(lVar28 + 8) = *(undefined1 *)(lVar28 + 2);
    break;
  case 0x14d:
    if (*(long *)(lVar28 + 8) == 0) {
      if (*(long *)(lVar28 + -0x10) != 0) {
        sqlite3ExprDeleteNN(*param_5);
      }
    }
    else {
      *(long *)(*(long *)(lVar28 + 8) + 0x48) = *(long *)(lVar28 + -0x10);
    }
    goto switchD_010845d8_caseD_7d;
  case 0x14f:
    lVar6 = sqlite3DbMallocZero(*param_5,0x90);
    if (lVar6 == 0) {
      if (*(long *)(lVar28 + 8) != 0) {
        sqlite3ExprDeleteNN(*param_5);
      }
      *(undefined8 *)(lVar28 + 8) = 0;
    }
    else {
      *(undefined1 *)(lVar6 + 0x20) = 0xa5;
      *(undefined8 *)(lVar6 + 0x48) = *(undefined8 *)(lVar28 + 8);
      *(long *)(lVar28 + 8) = lVar6;
    }
    break;
  case 0x151:
    lVar6 = sqlite3DbMallocZero(*param_5,0x90);
    *(long *)(lVar28 + -0x10) = lVar6;
    if (lVar6 != 0) {
      puVar27 = *(____const_u8 *)(lVar28 + 8);
      if (puVar27 == (____const_u8)0x0) {
        puVar7 = (____u8)0x0;
      }
      else {
        uVar25 = (ulong)*(uint *)(lVar28 + 0x10);
        puVar7 = (____u8)sqlite3DbMallocRawNN(*param_5,uVar25 + 1);
        if (puVar7 != (____u8)0x0) {
          memcpyFast(puVar7,puVar27,uVar25);
          puVar7[uVar25] = 0;
        }
      }
      **(undefined8 **)(lVar28 + -0x10) = puVar7;
    }
    break;
  case 0x152:
switchD_010845d8_caseD_152:
    uVar16 = *(undefined8 *)(lVar28 + -0x10);
LAB_010869f8:
    *(undefined8 *)(lVar28 + -0x58) = uVar16;
  }
switchD_010845d8_caseD_e3:
  puVar17 = (ushort *)(lVar28 + (long)(int)(char)yyRuleInfoNRhs[uVar21] * 0x18);
  uVar1 = *(ushort *)(yyRuleInfoLhs + uVar21 * 2);
  puVar17[0xc] = *(ushort *)
                  (yy_action +
                  (ulong)uVar1 * 2 + (long)*(short *)(yy_reduce_ofst + (ulong)*puVar17 * 2) * 2);
  *param_1 = (long)(puVar17 + 0xc);
  puVar17[0xd] = uVar1;
  return;
switchD_010845d8_caseD_85:
  *(undefined8 *)(lVar28 + -0x28) = *(undefined8 *)(lVar28 + 8);
  goto switchD_010845d8_caseD_e3;
switchD_010845d8_caseD_7d:
  *(undefined8 *)(lVar28 + -0x10) = *(undefined8 *)(lVar28 + 8);
  goto switchD_010845d8_caseD_e3;
}

