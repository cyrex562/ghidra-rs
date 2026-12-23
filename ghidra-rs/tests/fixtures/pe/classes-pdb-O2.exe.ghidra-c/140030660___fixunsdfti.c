
ulong128 * __cdecl __fixunsdfti(ulong128 *__return_storage_ptr__,double param_1)

{
  uint uVar1;
  ulong128 *in_XMM0_Qa;
  
  uVar1 = (uint)((ulonglong)in_XMM0_Qa >> 0x34) & 0x7ff;
  if ((0x3fe < uVar1 && -1 < (longlong)in_XMM0_Qa) && (0xffffff7f < uVar1 - 0x47f)) {
    if (uVar1 < 0x433) {
      in_XMM0_Qa = (ulong128 *)
                   (CONCAT71((int7)((ulonglong)in_XMM0_Qa >> 8),
                             '3' - (char)((ulonglong)in_XMM0_Qa >> 0x34)) & 0xfffffffffffff);
    }
    else {
      in_XMM0_Qa = (ulong128 *)0x0;
    }
  }
  return in_XMM0_Qa;
}

