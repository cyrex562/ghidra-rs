
undefined1 * tokenExpr(long *param_1,undefined1 param_2,____const_u8 param_3,ulong param_4)

{
  ____u8 dest;
  u8 uVar1;
  byte bVar2;
  undefined1 *puVar3;
  long *plVar4;
  ulong uVar5;
  long lVar6;
  undefined4 uVar7;
  ulong uVar8;
  u8 uVar9;
  
  puVar3 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,(param_4 & 0xffffffff) + 0x49);
  if (puVar3 != (undefined1 *)0x0) {
    *puVar3 = param_2;
    dest = puVar3 + 0x48;
    *(undefined4 *)(puVar3 + 4) = 0x800000;
    *(undefined2 *)(puVar3 + 1) = 0;
    *(undefined8 *)(puVar3 + 0x2c) = 0xffff000000000000;
    *(undefined8 *)(puVar3 + 0x18) = 0;
    *(undefined8 *)(puVar3 + 0x20) = 0;
    *(undefined8 *)(puVar3 + 0x38) = 0;
    *(undefined8 *)(puVar3 + 0x40) = 0;
    *(____u8 *)(puVar3 + 8) = dest;
    *(undefined8 *)(puVar3 + 0x10) = 0;
    memcpyFast(dest,param_3,param_4 & 0xffffffff);
    dest[param_4 & 0xffffffff] = 0;
    bVar2 = puVar3[0x48];
    if ((char)sqlite3CtypeMap[bVar2] < '\0') {
      uVar7 = 0x4800040;
      uVar5 = 0;
      if (bVar2 != 0x22) {
        uVar7 = 0x4800000;
      }
      *(undefined4 *)(puVar3 + 4) = uVar7;
      uVar1 = 0x5d;
      if (bVar2 != 0x5b) {
        uVar1 = bVar2;
      }
      uVar8 = 1;
      while( true ) {
        uVar9 = dest[(int)uVar8];
        if ((dest[(int)uVar8] == uVar1) &&
           (uVar8 = (long)(int)uVar8 + 1, uVar9 = uVar1, dest[uVar8] != uVar1)) break;
        dest[uVar5] = uVar9;
        uVar5 = uVar5 + 1;
        uVar8 = (ulong)((int)uVar8 + 1);
      }
      dest[uVar5 & 0xffffffff] = 0;
    }
    bVar2 = *(byte *)((long)param_1 + 0x10c);
    *(undefined4 *)(puVar3 + 0x28) = 1;
    if ((3 < bVar2) || (bVar2 == 2)) {
      if (*param_1 == 0) {
        plVar4 = (long *)sqlite3Malloc(0x20);
      }
      else {
        plVar4 = (long *)sqlite3DbMallocRawNN(*param_1,0x20);
      }
      if (plVar4 != (long *)0x0) {
        plVar4[2] = param_4;
        plVar4[3] = 0;
        lVar6 = param_1[0x31];
        *plVar4 = (long)puVar3;
        plVar4[1] = (long)param_3;
        param_1[0x31] = (long)plVar4;
        plVar4[3] = lVar6;
      }
    }
  }
  return puVar3;
}

