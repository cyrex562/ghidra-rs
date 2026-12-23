
void sqlite3AddNotNull(long param_1,byte param_2)

{
  ushort uVar1;
  long lVar2;
  long lVar3;
  
  lVar2 = *(long *)(param_1 + 0x138);
  if ((lVar2 != 0) && (0 < *(short *)(lVar2 + 0x36))) {
    lVar3 = *(long *)(lVar2 + 8) + (ulong)((int)*(short *)(lVar2 + 0x36) - 1) * 0x10;
    *(byte *)(lVar3 + 8) = *(byte *)(lVar3 + 8) & 0xf0 | param_2 & 0xf;
    uVar1 = *(ushort *)(lVar3 + 0xe);
    *(uint *)(lVar2 + 0x30) = *(uint *)(lVar2 + 0x30) | 0x800;
    if ((uVar1 >> 3 & 1) != 0) {
      for (lVar3 = *(long *)(lVar2 + 0x10); lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x28)) {
        if (*(short *)(lVar2 + 0x36) + -1 == (int)**(short **)(lVar3 + 8)) {
          *(ushort *)(lVar3 + 99) = *(ushort *)(lVar3 + 99) | 8;
        }
      }
    }
  }
  return;
}

