
void sqlite3Savepoint(long *param_1,uint param_2,undefined8 *param_3)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  ____u8 dest;
  long lVar4;
  char *pcVar5;
  undefined8 uVar6;
  long lVar7;
  ulong uVar8;
  byte bVar9;
  undefined4 uVar10;
  ____const_u8 src;
  ulong uVar11;
  
  if (param_3 == (undefined8 *)0x0) {
    return;
  }
  src = (____const_u8)*param_3;
  if (src == (____const_u8)0x0) {
    return;
  }
  uVar11 = (ulong)*(uint *)(param_3 + 1);
  dest = (____u8)sqlite3DbMallocRawNN(*param_1,uVar11 + 1);
  if (dest == (____u8)0x0) {
    return;
  }
  memcpyFast(dest,src,uVar11);
  dest[uVar11] = 0;
  bVar9 = *dest;
  if ((char)sqlite3CtypeMap[bVar9] < '\0') {
    uVar11 = 0;
    bVar1 = 0x5d;
    if (bVar9 != 0x5b) {
      bVar1 = bVar9;
    }
    uVar8 = 1;
    while( true ) {
      bVar9 = dest[(int)uVar8];
      if ((dest[(int)uVar8] == bVar1) &&
         (uVar8 = (long)(int)uVar8 + 1, bVar9 = bVar1, dest[uVar8] != bVar1)) break;
      dest[uVar11] = bVar9;
      uVar11 = uVar11 + 1;
      uVar8 = (ulong)((int)uVar8 + 1);
    }
    dest[uVar11 & 0xffffffff] = 0;
    lVar4 = param_1[2];
    if (lVar4 == 0) goto LAB_01087660;
LAB_01087688:
    lVar7 = *param_1;
    if (((*(code **)(lVar7 + 0x1f0) == (code *)0x0) || (*(char *)(lVar7 + 0xc5) != '\0')) ||
       (*(char *)((long)param_1 + 0x10c) != '\0')) {
LAB_010876a4:
      sqlite3VdbeAddOp4(lVar4,0,param_2,0,0,dest,0xfffffff9);
      return;
    }
    uVar2 = (**(code **)(lVar7 + 0x1f0))
                      (*(undefined8 *)(lVar7 + 0x1f8),0x20,
                       sqlite3Savepoint_az_rel +
                       *(int *)(sqlite3Savepoint_az_rel + (ulong)param_2 * 4),dest,0,param_1[0x2a]);
    if (uVar2 == 1) {
      uVar10 = 0x17;
      pcVar5 = "not authorized";
    }
    else {
      if ((uVar2 & 0xfffffffd) == 0) {
        if (uVar2 == 0) goto LAB_010876a4;
        goto LAB_01087734;
      }
      uVar10 = 1;
      pcVar5 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar5);
    *(undefined4 *)(param_1 + 3) = uVar10;
  }
  else {
    lVar4 = param_1[2];
    if (lVar4 != 0) goto LAB_01087688;
LAB_01087660:
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar4 = sqlite3VdbeCreate(param_1);
    if (lVar4 != 0) goto LAB_01087688;
  }
LAB_01087734:
  lVar4 = *param_1;
  if (lVar4 != 0) {
    if (*(long *)(lVar4 + 0x2f8) != 0) {
      measureAllocationSize(lVar4,dest);
      return;
    }
    if (dest < *(____u8 *)(lVar4 + 0x1e8)) {
      if (dest < *(____u8 *)(lVar4 + 0x1d8)) {
        if (dest < *(____u8 *)(lVar4 + 0x1e0)) goto LAB_01087780;
        uVar6 = *(undefined8 *)(lVar4 + 0x1c0);
        *(____u8 *)(lVar4 + 0x1c0) = dest;
      }
      else {
        uVar6 = *(undefined8 *)(lVar4 + 0x1d0);
        *(____u8 *)(lVar4 + 0x1d0) = dest;
      }
      *(undefined8 *)dest = uVar6;
      return;
    }
  }
LAB_01087780:
  if (sqlite3Config != 0) {
    iVar3 = (*DAT_01118580)(dest);
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010877d8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(dest);
  return;
}

