
/* WARNING: Unknown calling convention */

f32 tan_f32(f32 x)

{
  uint uVar1;
  f32 fVar2;
  double *pdVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double local_10;
  
                    /* Unresolved local var: f64 t1pio2@[???]
                       Unresolved local var: f64 t2pio2@[???]
                       Unresolved local var: f64 t3pio2@[???]
                       Unresolved local var: f64 t4pio2@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: i32 n@[???] */
  fVar2 = (f32)ABS((float)x);
  if ((uint)fVar2 < 0x3f490fdb) {
    if ((uint)fVar2 < 0x39800000) {
      return x;
    }
    dVar4 = (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 u@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???] */
    dVar5 = dVar4 * dVar4;
    dVar7 = dVar5 * dVar5;
    dVar6 = dVar5 * dVar4;
  }
  else {
    if ((uint)fVar2 < 0x407b53d2) {
      if ((uint)fVar2 < 0x4016cbe4) {
        pdVar3 = (double *)&DAT_0002c8b8;
LAB_0002c70c:
        if ((uint)x < 0x80000000) {
          pdVar3 = pdVar3 + 1;
        }
        dVar4 = *pdVar3 + (double)(float)x;
        dVar5 = dVar4 * dVar4;
        return (f32)(float)(-1.0 / (dVar4 + dVar4 * dVar5 * (DAT_0002c880 + dVar5 * DAT_0002c878) +
                                   dVar4 * dVar5 * dVar5 * dVar5 *
                                   (DAT_0002c870 + dVar5 * DAT_0002c868 +
                                   dVar5 * dVar5 * (DAT_0002c860 + dVar5 * DAT_0002c858))));
      }
      pdVar3 = (double *)&DAT_0002c8a8;
    }
    else {
      if (0x40e231d5 < (uint)fVar2) {
        if (0xfe < (uint)fVar2 >> 0x17) {
          return (f32)((float)x - (float)x);
        }
        uVar1 = rem_pio2f(x,(f64 *)&local_10);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 u@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r0@[???] */
        dVar4 = local_10 * local_10;
        dVar5 = local_10 + local_10 * dVar4 * (DAT_0002c880 + dVar4 * DAT_0002c878) +
                local_10 * dVar4 * dVar4 * dVar4 *
                (DAT_0002c870 + dVar4 * DAT_0002c868 +
                dVar4 * dVar4 * (DAT_0002c860 + dVar4 * DAT_0002c858));
        dVar4 = -1.0 / dVar5;
        if ((uVar1 & 1) == 0) {
          dVar4 = dVar5;
        }
        return (f32)(float)dVar4;
      }
      if ((uint)fVar2 < 0x40afede0) {
        pdVar3 = (double *)&UNK_0002c898;
        goto LAB_0002c70c;
      }
      pdVar3 = (double *)&UNK_0002c888;
    }
    if ((uint)x < 0x80000000) {
      pdVar3 = pdVar3 + 1;
    }
    dVar4 = *pdVar3 + (double)(float)x;
    dVar5 = dVar4 * dVar4;
    dVar7 = dVar5 * dVar5;
    dVar6 = dVar4 * dVar5;
  }
  return (f32)(float)(dVar4 + dVar6 * (DAT_0002c880 + dVar5 * DAT_0002c878) +
                     dVar6 * dVar7 *
                     (DAT_0002c870 + dVar5 * DAT_0002c868 +
                     dVar7 * (DAT_0002c860 + dVar5 * DAT_0002c858)));
}

