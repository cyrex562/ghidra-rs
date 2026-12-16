
/* WARNING: Unknown calling convention */

f32 atanf(f32 x)

{
  bool bVar1;
  uint uVar2;
  float fVar3;
  undefined4 in_f1;
  double dVar4;
  undefined1 local_10 [16];
  
  dVar4 = (double)CONCAT44(x,in_f1);
                    /* Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: ?usize id@[???]
                       Unresolved local var: f32 x_@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 s1@[???]
                       Unresolved local var: f32 s2@[???] */
  fVar3 = (float)dVar4;
  uVar2 = (uint)(float)ABS(dVar4) >> 0x17;
  if (uVar2 < 0x99) {
    bVar1 = (uint)(float)ABS(dVar4) >> 0x15 < 0x1f7;
    if ((bVar1) && (uVar2 < 0x73)) {
      if (uVar2 == 0) {
        return (f32)local_10;
      }
    }
    else {
      if (bVar1) {
        return (f32)fVar3;
      }
                    /* Unresolved local var: usize id_@[???]
                       Unresolved local var: f32 z_@[???] */
      if ((int)fVar3 < 0) {
        return (f32)fVar3;
      }
    }
  }
  else if (!NAN(dVar4)) {
    fVar3 = (float)((uint)((~(ulonglong)(uint)fVar3 & 0xffffffff) >> 0x1d) & 4);
  }
  return (f32)fVar3;
}

