
ulong sqlite3_bind_double(double param_1,long param_2,int param_3)

{
  ulong uVar1;
  long lVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 == 0) {
    lVar2 = *(long *)(param_2 + 0x88) + (long)param_3 * 0x38;
    if ((*(ushort *)(lVar2 + -0x30) & 0x2400) == 0) {
      *(undefined2 *)(lVar2 + -0x30) = 1;
    }
    else {
      uVar1 = uVar1 & 0xffffffff;
      vdbeMemClearExternAndSetNull(lVar2 + -0x38);
    }
    if (!NAN(param_1)) {
      *(double *)(lVar2 + -0x38) = param_1;
      *(undefined2 *)(lVar2 + -0x30) = 8;
    }
  }
  return uVar1;
}

