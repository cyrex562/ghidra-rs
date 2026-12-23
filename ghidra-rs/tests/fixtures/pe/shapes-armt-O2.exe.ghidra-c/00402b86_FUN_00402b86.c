
void FUN_00402b86(char *param_1,int param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  uint uVar2;
  uint uVar3;
  
  if (param_4 != 0) {
    do {
      if (*param_1 == '\0') {
        if (param_3 != 0) {
          uVar3 = 0;
          goto LAB_00402bac;
        }
        uVar3 = 0;
        goto LAB_00402bcc;
      }
      param_1 = param_1 + 1;
      param_4 = param_4 - 1;
    } while (param_4 != 0);
  }
  goto LAB_00402ba0;
  while( true ) {
    param_1[uVar3] = *(char *)(param_2 + uVar3);
    uVar2 = uVar3 + 1;
    if ((param_4 - 1 == uVar3) || (uVar3 = uVar2, param_3 <= uVar2)) break;
LAB_00402bac:
    if (*(char *)(param_2 + uVar3) == '\0') goto LAB_00402bcc;
  }
  uVar3 = uVar2;
  if (param_4 != uVar2) {
LAB_00402bcc:
    param_1[uVar3] = '\0';
    return;
  }
LAB_00402ba0:
                    /* WARNING: Does not return */
  pcVar1 = (code *)software_udf(0xfe,0x402ba0);
  (*pcVar1)();
}

