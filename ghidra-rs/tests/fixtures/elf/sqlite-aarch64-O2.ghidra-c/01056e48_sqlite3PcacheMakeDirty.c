
void sqlite3PcacheMakeDirty(long param_1)

{
  ushort uVar1;
  long *plVar2;
  long lVar3;
  
  uVar1 = *(ushort *)(param_1 + 0x34);
  if ((uVar1 & 0x11) != 0) {
    *(ushort *)(param_1 + 0x34) = uVar1 & 0xffef;
    if ((uVar1 & 1) != 0) {
      plVar2 = *(long **)(param_1 + 0x18);
      *(ushort *)(param_1 + 0x34) = uVar1 & 0xffef ^ 3;
      lVar3 = *plVar2;
      *(long *)(param_1 + 0x38) = lVar3;
      *(undefined8 *)(param_1 + 0x40) = 0;
      if (lVar3 == 0) {
        plVar2[1] = param_1;
        if (*(char *)((long)plVar2 + 0x2c) != '\0') {
          *(undefined1 *)((long)plVar2 + 0x2d) = 1;
        }
      }
      else {
        *(long *)(lVar3 + 0x40) = param_1;
      }
      *plVar2 = param_1;
      if (((uVar1 >> 3 & 1) == 0) && (plVar2[2] == 0)) {
        plVar2[2] = param_1;
      }
    }
  }
  return;
}

