
undefined8 * FUN_1400524a0(undefined8 *param_1,uint param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  uint uVar4;
  
  if (((param_2 & 3) == 0) ||
     (param_1 = FUN_140052100(param_1,*(int *)("0123456789abcdef" +
                                              (ulonglong)(param_2 & 3) * 4 + 0x10),0),
     param_1 != (undefined8 *)0x0)) {
    uVar4 = (int)param_2 >> 2;
    if (uVar4 == 0) {
      return param_1;
    }
    puVar3 = DAT_1400705e0;
    if (DAT_1400705e0 != (undefined8 *)0x0) goto LAB_1400525cf;
    FUN_140051fe0(1);
    puVar3 = DAT_1400705e0;
    if (DAT_1400705e0 == (undefined8 *)0x0) {
      FUN_140051fe0(0);
      if (DAT_140070578 == (undefined8 *)0x0) {
        if (((longlong)(PTR_DAT_14006f118 + -0x1400705f0) >> 3) + 5U < 0x121) {
          puVar3 = (undefined8 *)PTR_DAT_14006f118;
          PTR_DAT_14006f118 = PTR_DAT_14006f118 + 0x28;
        }
        else {
          puVar3 = malloc(0x28);
          if (puVar3 == (undefined8 *)0x0) {
            DAT_1400705e0 = (undefined8 *)0x0;
            return (undefined8 *)0x0;
          }
        }
        puVar3[1] = 0x200000001;
      }
      else {
        puVar3 = DAT_140070578;
        DAT_140070578 = (undefined8 *)*DAT_140070578;
      }
      if (DAT_140070500 == 2) {
        LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
      }
      puVar3[2] = 0x100000000;
      *(undefined4 *)(puVar3 + 3) = 0x271;
      DAT_1400705e0 = puVar3;
      *puVar3 = 0;
    }
    while( true ) {
      do {
        if (DAT_140070500 == 2) {
          LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070538);
        }
LAB_1400525cf:
        do {
          puVar1 = puVar3;
          puVar2 = param_1;
          if ((uVar4 & 1) != 0) {
            puVar2 = (undefined8 *)FUN_140052340((longlong)param_1,(longlong)puVar1);
            if (puVar2 == (undefined8 *)0x0) {
              return (undefined8 *)0x0;
            }
            if (param_1 != (undefined8 *)0x0) {
              if (*(int *)(param_1 + 1) < 10) {
                FUN_140051fe0(0);
                *param_1 = (&DAT_140070570)[*(int *)(param_1 + 1)];
                (&DAT_140070570)[*(int *)(param_1 + 1)] = param_1;
                if (DAT_140070500 == 2) {
                  LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
                }
              }
              else {
                free(param_1);
              }
            }
          }
          uVar4 = (int)uVar4 >> 1;
          if (uVar4 == 0) {
            return puVar2;
          }
          puVar3 = (undefined8 *)*puVar1;
          param_1 = puVar2;
        } while ((undefined8 *)*puVar1 != (undefined8 *)0x0);
        FUN_140051fe0(1);
        puVar3 = (undefined8 *)*puVar1;
      } while (puVar3 != (undefined8 *)0x0);
      puVar3 = (undefined8 *)FUN_140052340((longlong)puVar1,(longlong)puVar1);
      *puVar1 = puVar3;
      if (puVar3 == (undefined8 *)0x0) break;
      *puVar3 = 0;
    }
  }
  return (undefined8 *)0x0;
}

