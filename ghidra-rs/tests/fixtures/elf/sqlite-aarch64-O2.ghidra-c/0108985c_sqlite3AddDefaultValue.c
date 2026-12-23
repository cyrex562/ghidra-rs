
void sqlite3AddDefaultValue(long *param_1,code *param_2,long param_3,int param_4)

{
  long lVar1;
  byte bVar2;
  uint uVar3;
  bool bVar4;
  int iVar5;
  code *dest;
  undefined8 uVar6;
  ulong uVar7;
  long lVar8;
  long lVar9;
  undefined8 *puVar10;
  ____const_u8 src;
  usize len;
  undefined8 local_a0;
  code *pcStack_98;
  code *local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  ulong uStack_78;
  undefined8 uStack_70;
  undefined8 uStack_68;
  undefined8 local_60;
  
  lVar9 = param_1[0x27];
  lVar8 = *param_1;
  if (lVar9 == 0) goto LAB_01089a7c;
  bVar4 = false;
  if (*(char *)(lVar8 + 0xc5) != '\0') {
    bVar4 = *(char *)(lVar8 + 0xc4) != '\x01';
  }
  local_80 = CONCAT26(local_80._6_2_,(uint6)CONCAT14(bVar4,(undefined4)local_80)) | 0x400000000;
  lVar1 = *(long *)(lVar9 + 8) + (long)*(short *)(lVar9 + 0x36) * 0x10;
  pcStack_98 = exprNodeIsConstant;
  local_90 = sqlite3SelectWalkFail;
  puVar10 = (undefined8 *)(lVar1 + -0x10);
  uStack_78 = uStack_78 & 0xffffffff00000000;
  if (param_2 != (code *)0x0) {
    walkExpr(&local_a0,param_2);
    if (local_80._4_2_ == 0) {
      sqlite3ErrorMsg(param_1,"default value of column [%s] is not constant",*puVar10);
      goto LAB_01089a7c;
    }
  }
  if ((*(ushort *)(lVar1 + -2) & 0x60) != 0) {
    sqlite3ErrorMsg(param_1,"cannot use DEFAULT on a generated column");
    goto LAB_01089a7c;
  }
  src = (____const_u8)(param_3 + -1);
  uVar7 = (ulong)((param_4 - (int)param_3) + 1);
  local_60 = 0;
  pcStack_98 = (code *)0x0;
  uStack_88 = 0;
  local_90 = (code *)0x0;
  uStack_78 = 0;
  local_80 = 0;
  uStack_68 = 0;
  uStack_70 = 0;
  local_a0 = (long *)0xb4;
  do {
    src = src + 1;
    uVar3 = (int)uVar7 - 1;
    uVar7 = (ulong)uVar3;
  } while ((sqlite3CtypeMap[*src] & 1) != 0);
  if (0 < (int)uVar3) {
    do {
      if ((sqlite3CtypeMap[src[uVar7 - 1]] & 1) == 0) goto LAB_01089970;
      iVar5 = (int)uVar7;
      uVar3 = iVar5 - 1;
      uVar7 = (ulong)uVar3;
    } while (uVar3 != 0 && 0 < iVar5);
    uVar7 = 0;
  }
LAB_01089970:
  len = (usize)(int)uVar7;
  dest = (code *)sqlite3DbMallocRawNN(lVar8,len + 1);
  if (dest != (code *)0x0) {
    memcpyFast((____u8)dest,src,len);
    dest[len] = (code)0x0;
  }
  local_a0 = (long *)CONCAT44(0x1000,(undefined4)local_a0);
  pcStack_98 = dest;
  local_90 = param_2;
  uVar6 = exprDup(lVar8,&local_a0,1,0);
  if (dest != (code *)0x0) {
    if (lVar8 == 0) {
LAB_01089a1c:
      if (sqlite3Config != 0) {
        iVar5 = (*DAT_01118580)(dest);
        sqlite3Stat = sqlite3Stat - iVar5;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(dest);
    }
    else if (*(long *)(lVar8 + 0x2f8) == 0) {
      if (*(code **)(lVar8 + 0x1e8) <= dest) goto LAB_01089a1c;
      if (dest < *(code **)(lVar8 + 0x1d8)) {
        if (dest < *(code **)(lVar8 + 0x1e0)) goto LAB_01089a1c;
        *(undefined8 *)dest = *(undefined8 *)(lVar8 + 0x1c0);
        *(code **)(lVar8 + 0x1c0) = dest;
      }
      else {
        *(undefined8 *)dest = *(undefined8 *)(lVar8 + 0x1d0);
        *(code **)(lVar8 + 0x1d0) = dest;
      }
    }
    else {
      measureAllocationSize(lVar8,dest);
    }
  }
  sqlite3ColumnSetExpr(param_1,lVar9,puVar10,uVar6);
LAB_01089a7c:
  bVar2 = *(byte *)((long)param_1 + 0x10c);
  if (1 < bVar2) {
    local_80 = 0;
    uStack_78 = 0;
    pcStack_98 = renameUnmapExprCb;
    local_90 = renameUnmapSelectCb;
    uStack_88 = 0;
    *(undefined1 *)((long)param_1 + 0x10c) = 3;
    local_a0 = param_1;
    if (param_2 != (code *)0x0) {
      walkExpr(&local_a0,param_2);
    }
    *(byte *)((long)param_1 + 0x10c) = bVar2;
  }
  if (param_2 != (code *)0x0) {
    sqlite3ExprDeleteNN(lVar8,param_2);
  }
  return;
}

