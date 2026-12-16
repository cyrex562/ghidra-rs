
/* WARNING: Unknown calling convention */

c_long lrintf(f32 x)

{
  float fVar1;
  float fVar2;
  undefined4 in_f1;
  double dVar3;
  
  dVar3 = (double)CONCAT44(x,in_f1);
                    /* Unresolved local var: f32 toint@[???]
                       Unresolved local var: u32 a@[???]
                       Unresolved local var: u32 e@[???]
                       Unresolved local var: u32 s@[???]
                       Unresolved local var: f32 y@[???] */
  fVar1 = (float)dVar3;
  if (((uint)fVar1 & 0x7f000000) < 0x4a800001) {
    if ((int)fVar1 < 0) {
      fVar2 = (float)(dVar3 + -8388608.0) + 8388608.0;
    }
    else {
      fVar2 = (float)(dVar3 + 8388608.0) + -8388608.0;
    }
    dVar3 = (double)fVar2;
    if (dVar3 == 0.0) {
      dVar3 = (double)*(float *)(&DAT_000113b0 + (~(uint)fVar1 >> 0x1d & 4));
    }
  }
  return (int)dVar3;
}

