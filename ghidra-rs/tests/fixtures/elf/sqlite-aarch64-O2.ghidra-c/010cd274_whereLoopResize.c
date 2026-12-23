
undefined8 whereLoopResize(long param_1,long param_2,int param_3)

{
  uint uVar1;
  int iVar2;
  ____u8 dest;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  if (param_3 <= (int)(uint)*(ushort *)(param_2 + 0x30)) {
    return 0;
  }
  uVar1 = param_3 + 7U & 0xfffffff8;
  dest = (____u8)sqlite3DbMallocRawNN(param_1,(ulong)uVar1 << 3);
  if (dest == (____u8)0x0) {
    return 7;
  }
  memcpyFast(dest,*(____const_u8 *)(param_2 + 0x38),(ulong)*(ushort *)(param_2 + 0x30) << 3);
  puVar4 = *(undefined8 **)(param_2 + 0x38);
  if (puVar4 == (undefined8 *)(param_2 + 0x48)) goto LAB_010cd374;
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar4);
      goto LAB_010cd374;
    }
    if (puVar4 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= puVar4) {
        uVar3 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_010cd374;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar4) {
        uVar3 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_010cd374;
      }
    }
  }
  if (puVar4 != (undefined8 *)0x0) {
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(puVar4);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar4);
  }
LAB_010cd374:
  *(____u8 *)(param_2 + 0x38) = dest;
  *(short *)(param_2 + 0x30) = (short)uVar1;
  return 0;
}

