
/* WARNING: Type propagation algorithm not settling */

____u8 exprDup(undefined8 param_1,____const_u8 param_2,int param_3,long *param_4)

{
  uint uVar1;
  undefined4 uVar2;
  usize uVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  ____u8 dest;
  ulong len;
  uint uVar10;
  uint uVar11;
  ____u8 local_68;
  
  if (param_4 == (long *)0x0) {
    uVar2 = dupedExprSize(param_2,param_3);
    dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar2);
    uVar10 = 0;
  }
  else {
    dest = (____u8)*param_4;
    uVar10 = 0x8000000;
  }
  if (dest == (____u8)0x0) {
    return (____u8)0x0;
  }
  if (((param_3 == 0) || (*param_2 == 0xb1)) || ((param_2[7] & 1) != 0)) {
    uVar8 = 0x48;
    uVar1 = *(uint *)(param_2 + 4);
  }
  else {
    uVar8 = 0x202c;
    if (*(long *)(param_2 + 0x10) == 0) {
      uVar8 = 0x4010;
      if (*(long *)(param_2 + 0x20) != 0) {
        uVar8 = 0x202c;
      }
      uVar1 = *(uint *)(param_2 + 4);
    }
    else {
      uVar1 = *(uint *)(param_2 + 4);
    }
  }
  if (((uVar1 >> 10 & 1) == 0) && (*(c_char **)(param_2 + 8) != (c_char *)0x0)) {
    uVar3 = strlen(*(c_char **)(param_2 + 8));
    uVar11 = ((uint)uVar3 & 0x3fffffff) + 1;
  }
  else {
    uVar11 = 0;
  }
  if (param_3 == 0) {
    uVar7 = 0x48;
    if ((uVar1 & 0x2000) != 0) {
      uVar7 = 0x2c;
    }
    if ((uVar1 & 0x4000) != 0) {
      uVar7 = 0x10;
    }
    len = (ulong)uVar7;
    memcpyFast(dest,param_2,len);
    if (uVar7 < 0x48) {
      fastMemset(dest + len,0,0x48 - len);
    }
  }
  else {
    memcpyFast(dest,param_2,(ulong)(uVar8 & 0x7c));
  }
  uVar10 = uVar8 & 0x6000 | uVar10 | *(uint *)(dest + 4) & 0xf7fe9fff;
  *(uint *)(dest + 4) = uVar10;
  if (uVar11 != 0) {
    *(____u8 *)(dest + 8) = dest + (uVar8 & 0x7c);
    memcpyFast(dest + (uVar8 & 0x7c),*(____const_u8 *)(param_2 + 8),(ulong)uVar11);
    uVar10 = *(uint *)(dest + 4);
  }
  if (((uVar10 | *(uint *)(param_2 + 4)) & 0x804000) == 0) {
    if ((*(uint *)(param_2 + 4) >> 0xb & 1) == 0) {
      uVar4 = sqlite3ExprListDup();
    }
    else {
      uVar4 = sqlite3SelectDup(param_1,*(undefined8 *)(param_2 + 0x20),param_3);
    }
    *(undefined8 *)(dest + 0x20) = uVar4;
  }
  uVar10 = *(uint *)(dest + 4);
  if ((uVar10 & 0x1006000) == 0) {
    if ((*(uint *)(param_2 + 4) & 0x804000) == 0) {
      lVar6 = *(long *)(param_2 + 0x10);
      if ((*dest != 0xb1) && (lVar6 != 0)) {
        lVar6 = exprDup(param_1,lVar6,0,0);
      }
      lVar5 = *(long *)(param_2 + 0x18);
      *(long *)(dest + 0x10) = lVar6;
      if (lVar5 == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = exprDup(param_1,lVar5,0,0);
      }
      *(undefined8 *)(dest + 0x18) = uVar4;
    }
  }
  else {
    if (param_3 == 0) {
      uVar8 = *(uint *)(param_2 + 4);
      iVar9 = 0x48;
    }
    else {
      uVar8 = *(uint *)(param_2 + 4);
      iVar9 = 0x48;
      if ((((*param_2 != 0xb1) && ((uVar8 >> 0x18 & 1) == 0)) &&
          (iVar9 = 0x2c, *(long *)(param_2 + 0x10) == 0)) &&
         (iVar9 = 0x10, *(long *)(param_2 + 0x20) != 0)) {
        iVar9 = 0x2c;
      }
    }
    if (((uVar8 >> 10 & 1) == 0) && (*(c_char **)(param_2 + 8) != (c_char *)0x0)) {
      uVar3 = strlen(*(c_char **)(param_2 + 8));
      iVar9 = ((uint)uVar3 & 0x3fffffff) + iVar9 + 1;
    }
    local_68 = dest + (iVar9 + 7U & 0xfffffff8);
    if ((uVar10 & 0x804000) == 0) {
      if (*(long *)(param_2 + 0x10) == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = exprDup(param_1,*(long *)(param_2 + 0x10),1,&local_68);
      }
      lVar6 = *(long *)(param_2 + 0x18);
      *(undefined8 *)(dest + 0x10) = uVar4;
      if (lVar6 == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = exprDup(param_1,lVar6,1,&local_68);
      }
      uVar8 = *(uint *)(param_2 + 4);
      *(undefined8 *)(dest + 0x18) = uVar4;
    }
    if ((uVar8 >> 0x18 & 1) != 0) {
      uVar4 = sqlite3WindowDup(param_1,dest,*(undefined8 *)(param_2 + 0x40));
      *(undefined8 *)(dest + 0x40) = uVar4;
    }
    if (param_4 != (long *)0x0) {
      *param_4 = (long)local_68;
    }
  }
  return dest;
}

