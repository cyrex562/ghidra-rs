
undefined1  [16] dense_switch(int param_1,uint param_2,ulong param_3)

{
  ulong uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  
  uVar2 = (uint)param_3;
  if (param_1 == 10) {
    uVar1 = (ulong)~param_2;
    goto LAB_00401bec;
  }
  if (param_1 < 0xb) {
    if (param_1 == 9) {
      uVar1 = (ulong)-param_2;
      goto LAB_00401bec;
    }
    if (param_1 < 10) {
      if (param_1 == 8) {
        uVar1 = (ulong)(uint)((int)param_2 >> ((byte)param_3 & 0xf));
        param_3 = uVar1;
        goto LAB_00401bec;
      }
      if (param_1 < 9) {
        if (param_1 == 7) {
          uVar1 = (ulong)(param_2 << ((byte)param_3 & 0xf));
          param_3 = uVar1;
          goto LAB_00401bec;
        }
        if (param_1 < 8) {
          if (param_1 == 6) {
            uVar1 = (ulong)(param_2 ^ uVar2);
            goto LAB_00401bec;
          }
          if (param_1 < 7) {
            if (param_1 == 5) {
              uVar1 = (ulong)(param_2 | uVar2);
              goto LAB_00401bec;
            }
            if (param_1 < 6) {
              if (param_1 == 4) {
                uVar1 = (ulong)(param_2 & uVar2);
                goto LAB_00401bec;
              }
              if (param_1 < 5) {
                if (param_1 == 3) {
                  if (uVar2 == 0) {
                    uVar1 = 0;
                  }
                  else {
                    uVar1 = (long)(int)param_2 / (long)(int)uVar2 & 0xffffffff;
                    param_3 = (long)(int)param_2 % (long)(int)uVar2 & 0xffffffff;
                  }
                  goto LAB_00401bec;
                }
                if (param_1 < 4) {
                  if (param_1 == 2) {
                    uVar1 = (ulong)(param_2 * uVar2);
                    goto LAB_00401bec;
                  }
                  if (param_1 < 3) {
                    if (param_1 == 0) {
                      uVar1 = (ulong)(uVar2 + param_2);
                      param_3 = (ulong)param_2;
                      goto LAB_00401bec;
                    }
                    if (param_1 == 1) {
                      uVar1 = (ulong)(param_2 - uVar2);
                      goto LAB_00401bec;
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  uVar1 = 0;
LAB_00401bec:
  auVar3._8_8_ = param_3;
  auVar3._0_8_ = uVar1;
  return auVar3;
}

