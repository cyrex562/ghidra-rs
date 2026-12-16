
f64 modf(f64 x,f64 *iptr)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  double in_f1;
  double dVar4;
  
                    /* Unresolved local var: math.modf.Modf(f64) r@[???] */
  if (in_f1 == -INFINITY) {
    *(undefined4 *)((int)iptr + 4) = 0;
    uVar3 = 0xfffffffffff00000;
    *(undefined4 *)iptr = 0xfff00000;
    uVar2 = 0x10000;
  }
  else {
    uVar3 = 0x10000;
    if (in_f1 == INFINITY) {
      *(undefined4 *)((int)iptr + 4) = 0;
      uVar3 = 0x7ff00000;
      *(undefined4 *)iptr = 0x7ff00000;
      uVar2 = 0x10000;
    }
    else if (NAN(in_f1)) {
      *(undefined4 *)((int)iptr + 4) = 0;
      *(undefined4 *)iptr = 0x7ff80000;
      uVar2 = 0x10000;
    }
    else {
      dVar4 = in_f1;
                    /* Unresolved local var: f64 ipart@[???] */
      trunc((f64)in_f1);
      uVar1 = (ulonglong)in_f1 >> 0x20;
      *iptr = (f64)dVar4;
      uVar2 = (ulonglong)in_f1 & 0xffffffff | uVar1 ^ 0x80000000;
      uVar3 = uVar1 ^ 0x80000000;
      if (uVar2 != 0) {
        uVar3 = uVar1 ^ 0x80000000;
      }
    }
  }
  return (f64)CONCAT44((int)uVar2,(int)uVar3);
}

