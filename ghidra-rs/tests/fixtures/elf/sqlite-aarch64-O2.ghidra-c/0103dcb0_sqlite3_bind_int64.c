
ulong sqlite3_bind_int64(long param_1,int param_2,undefined8 param_3)

{
  ulong uVar1;
  long lVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 == 0) {
    lVar2 = *(long *)(param_1 + 0x88) + (long)param_2 * 0x38;
    if ((*(ushort *)(lVar2 + -0x30) & 0x2400) == 0) {
      *(undefined8 *)(lVar2 + -0x38) = param_3;
      *(undefined2 *)(lVar2 + -0x30) = 4;
    }
    else {
      uVar1 = uVar1 & 0xffffffff;
      vdbeReleaseAndSetInt64(lVar2 + -0x38,param_3);
    }
  }
  return uVar1;
}

