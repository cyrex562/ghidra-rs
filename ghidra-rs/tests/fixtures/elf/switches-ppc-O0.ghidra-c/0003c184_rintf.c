
/* WARNING: Unknown calling convention */

f32 rintf(f32 x)

{
  float fVar1;
  float fVar2;
  undefined4 in_f1;
  double dVar3;
  
                    /* Unresolved local var: f32 toint@[???]
                       Unresolved local var: u32 a@[???]
                       Unresolved local var: u32 e@[???]
                       Unresolved local var: u32 s@[???]
                       Unresolved local var: f32 y@[???] */
  dVar3 = (double)CONCAT44(x,in_f1);
  fVar2 = (float)dVar3;
  if (((uint)fVar2 & 0x7f000000) < 0x4a800001) {
    if ((int)fVar2 < 0) {
      fVar1 = (float)(dVar3 + -8388608.0) + 8388608.0;
    }
    else {
      fVar1 = (float)(dVar3 + 8388608.0) + -8388608.0;
    }
    if (fVar1 == 0.0) {
      fVar2 = (float)((uint)((~(ulonglong)(uint)fVar2 & 0xffffffff) >> 0x1d) & 4);
    }
  }
  return (f32)fVar2;
}

