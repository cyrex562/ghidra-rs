
ulong sqlite3_bind_zeroblob(long param_1,int param_2,uint param_3)

{
  ulong uVar1;
  long lVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 == 0) {
    lVar2 = *(long *)(param_1 + 0x88) + (long)param_2 * 0x38;
    if (((*(ushort *)(lVar2 + -0x30) & 0x2400) != 0) || (*(int *)(lVar2 + -0x18) != 0)) {
      uVar1 = uVar1 & 0xffffffff;
      vdbeMemClear(lVar2 + -0x38);
    }
    *(undefined4 *)(lVar2 + -0x2c) = 0;
    *(undefined2 *)(lVar2 + -0x30) = 0x4010;
    *(uint *)(lVar2 + -0x38) = param_3 & ((int)param_3 >> 0x1f ^ 0xffffffffU);
    *(undefined1 *)(lVar2 + -0x2e) = 1;
    *(undefined8 *)(lVar2 + -0x28) = 0;
  }
  return uVar1;
}

