
f16 __fminh(f16 x,f16 y)

{
  float fVar1;
  float fVar2;
  bool bVar3;
  undefined2 in_register_00000302;
  undefined2 in_register_00000306;
  float fVar4;
  
  fVar4 = (float)CONCAT22(in_register_00000306,y);
  fVar1 = (float)__aeabi_h2f((u16)x);
  if (!NAN(fVar1)) {
    fVar1 = (float)__aeabi_h2f((u16)y);
    if (NAN(fVar1)) {
      return (f16)(float)CONCAT22(in_register_00000302,x);
    }
    if ((short)((ushort)y ^ (ushort)x) < 0) {
      bVar3 = (short)x < 0;
    }
    else {
      fVar1 = (float)__aeabi_h2f((u16)y);
      fVar2 = (float)__aeabi_h2f((u16)x);
      bVar3 = fVar2 < fVar1;
    }
    if (bVar3) {
      fVar4 = (float)CONCAT22(in_register_00000302,x);
    }
  }
  return (f16)fVar4;
}

