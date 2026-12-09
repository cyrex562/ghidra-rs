
void __fastcall FUN_00402880(uint param_1,int param_2)

{
  if (((byte)DAT_00405090 & 0x20) == 0) {
    vcvtqq2ps_avx512vl(ZEXT416(param_1));
    return;
  }
  if (-param_2 == (uint)((int)param_1 < 0)) {
    return;
  }
  return;
}

