
/* WARNING: Unknown calling convention */

f32 acoshf(f32 x)

{
  f32 fVar1;
  undefined4 in_f1;
  double dVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  
  dVar2 = (double)CONCAT44(x,in_f1);
                    /* Unresolved local var: u32 u@[???] */
  if (((uint)(float)dVar2 >> 0x1e & 1) == 0) {
    dVar4 = (double)(float)(dVar2 + -1.0);
    dVar2 = (double)((float)(dVar4 * dVar4) + (float)(dVar4 + dVar4));
    sqrtf((f32)((ulonglong)dVar2 >> 0x20));
    fVar1 = log1p__func_132((f32)((ulonglong)(double)(float)(dVar4 + dVar2) >> 0x20));
  }
  else if (((uint)(float)dVar2 >> 0x17 & 0xff) < 0x8b) {
    dVar5 = -1.0;
    dVar3 = (double)(float)(dVar2 + dVar2);
    dVar4 = (double)((float)(dVar2 * dVar2) + -1.0);
    sqrtf((f32)((ulonglong)dVar4 >> 0x20));
    fVar1 = logf((f32)((ulonglong)
                       (double)(float)(dVar3 + (double)(float)(dVar5 / (double)(float)(dVar2 + dVar4
                                                                                      ))) >> 0x20));
  }
  else {
    logf(x);
    fVar1 = 9.18355e-41;
  }
  return fVar1;
}

