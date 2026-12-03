
/* WARNING: Unknown calling convention */

f32 sin_f32(f32 x)

{
  uint uVar1;
  f32 fVar2;
  double *pdVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double local_10;
  
                    /* Unresolved local var: f64 s1pio2@[???]
                       Unresolved local var: f64 s2pio2@[???]
                       Unresolved local var: f64 s3pio2@[???]
                       Unresolved local var: f64 s4pio2@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: i32 n@[???] */
  fVar2 = (f32)ABS((float)x);
  if ((uint)fVar2 < 0x3f490fdb) {
    if ((uint)fVar2 < 0x39800000) {
      return x;
    }
    local_10 = (double)(float)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???] */
    dVar4 = local_10 * local_10;
    dVar6 = DAT_00037828 + dVar4 * DAT_00037820;
    dVar5 = dVar4 * local_10;
  }
  else {
    if ((uint)fVar2 < 0x407b53d2) {
      if (0x4016cbe3 < (uint)fVar2) {
        pdVar3 = (double *)&DAT_00037860;
        if ((uint)x < 0x80000000) {
          pdVar3 = (double *)&DAT_00037868;
        }
        local_10 = *pdVar3 + (double)(float)x;
switchD_0003775c_caseD_2:
        dVar6 = local_10 * local_10;
        dVar5 = -(local_10 * dVar6);
        dVar4 = dVar6 * dVar6;
        dVar7 = DAT_00037838 + dVar6 * DAT_00037830;
        local_10 = dVar5 * (DAT_00037828 + dVar6 * DAT_00037820) - local_10;
        goto LAB_00037730;
      }
      if ((int)x < 0) {
        local_10 = DAT_00037870;
LAB_00037774:
        local_10 = (double)(float)x + local_10;
switchD_0003775c_caseD_3:
        local_10 = local_10 * local_10;
        return (f32)-(float)(local_10 * DAT_00037800 + 1.0 + local_10 * local_10 * DAT_00037818 +
                            local_10 * local_10 * local_10 *
                            (DAT_00037810 + local_10 * DAT_00037808));
      }
      local_10 = DAT_00037878;
LAB_000377bc:
      local_10 = (double)(float)x + local_10;
switchD_0003775c_caseD_1:
      local_10 = local_10 * local_10;
      return (f32)(float)(local_10 * DAT_00037800 + 1.0 + local_10 * local_10 * DAT_00037818 +
                         local_10 * local_10 * local_10 * (DAT_00037810 + local_10 * DAT_00037808));
    }
    if ((uint)fVar2 < 0x40e231d6) {
      if ((uint)fVar2 < 0x40afede0) {
        if (-1 < (int)x) {
          local_10 = DAT_00037858;
          goto LAB_00037774;
        }
        local_10 = DAT_00037850;
        goto LAB_000377bc;
      }
      pdVar3 = (double *)&DAT_00037840;
      if ((uint)x < 0x80000000) {
        pdVar3 = (double *)&DAT_00037848;
      }
      local_10 = *pdVar3 + (double)(float)x;
    }
    else {
      if (0xfe < (uint)fVar2 >> 0x17) {
        return (f32)((float)x - (float)x);
      }
      uVar1 = rem_pio2f(x,(f64 *)&local_10);
      switch(uVar1 & 3) {
      case 1:
        goto switchD_0003775c_caseD_1;
      case 2:
        goto switchD_0003775c_caseD_2;
      case 3:
        goto switchD_0003775c_caseD_3;
      }
    }
    dVar4 = local_10 * local_10;
    dVar6 = DAT_00037828 + dVar4 * DAT_00037820;
    dVar5 = local_10 * dVar4;
  }
  dVar7 = DAT_00037838 + dVar4 * DAT_00037830;
  local_10 = local_10 + dVar5 * dVar6;
  dVar4 = dVar4 * dVar4;
LAB_00037730:
  return (f32)(float)(local_10 + dVar5 * dVar4 * dVar7);
}

