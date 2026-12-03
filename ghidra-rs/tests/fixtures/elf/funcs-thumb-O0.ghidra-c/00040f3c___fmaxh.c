
f16 __fmaxh(f16 x,f16 y)

{
  float fVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  undefined2 in_register_00000302;
  float fVar5;
  undefined2 in_register_00000306;
  
  fVar4 = (float)CONCAT22(in_register_00000306,y);
  fVar5 = (float)CONCAT22(in_register_00000302,x);
  fVar1 = (float)__aeabi_h2f((u16)x);
  fVar2 = fVar4;
  if (!NAN(fVar1)) {
    fVar2 = (float)__aeabi_h2f((u16)y);
    if (NAN(fVar2)) {
      return (f16)fVar5;
    }
    if ((short)((ushort)y ^ (ushort)x) < 0) {
      if (-1 < (short)x) {
        fVar4 = fVar5;
      }
      return (f16)fVar4;
    }
    fVar1 = (float)__aeabi_h2f((u16)y);
    fVar3 = (float)__aeabi_h2f((u16)x);
    fVar2 = fVar5;
    if (fVar3 < fVar1) {
      fVar2 = fVar4;
    }
  }
  return (f16)fVar2;
}

