
void FUN_10002a52(int param_1,int param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  undefined1 *puVar2;
  int iVar3;
  uint uVar4;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfe,0x10002a90);
    (*pcVar1)();
  }
  uVar4 = 0;
  if (param_3 == 0) {
LAB_10002a76:
    if (uVar4 < param_3) {
      iVar3 = param_3 - uVar4;
      puVar2 = (undefined1 *)(param_1 + uVar4);
      do {
        *puVar2 = 0;
        iVar3 = iVar3 + -1;
        puVar2 = puVar2 + 1;
      } while (iVar3 != 0);
    }
  }
  else {
    do {
      if (*(char *)(param_2 + uVar4) == '\0') goto LAB_10002a76;
      *(char *)(param_1 + uVar4) = *(char *)(param_2 + uVar4);
      uVar4 = uVar4 + 1;
    } while (param_3 != uVar4);
  }
  return;
}

