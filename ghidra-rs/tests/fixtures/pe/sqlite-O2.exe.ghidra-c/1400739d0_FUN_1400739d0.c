
undefined8 *
FUN_1400739d0(longlong *param_1,int param_2,int param_3,char *param_4,int param_5,char *param_6,
             byte param_7)

{
  longlong lVar1;
  undefined8 *puVar2;
  char *pcVar3;
  int iVar4;
  
  if ((param_5 == 0x58 && param_3 == 0x55) ||
     ((param_3 == 0x56 && ((param_5 == 0x58 || (param_5 == 0x55)))))) {
    FUN_1400117e0(param_1);
LAB_140073a18:
    if (param_6 != (char *)0x0) {
      FUN_14004fd70(*param_1,param_6);
    }
    if (param_4 != (char *)0x0) {
      FUN_14004fd70(*param_1,param_4);
    }
    puVar2 = (undefined8 *)0x0;
  }
  else {
    lVar1 = *param_1;
    if (lVar1 == 0) {
      puVar2 = (undefined8 *)FUN_140002c10(0x90);
LAB_140073ac1:
      if (puVar2 == (undefined8 *)0x0) goto LAB_140073a18;
    }
    else {
      if (*(ushort *)(lVar1 + 0x1a4) < 0x90) {
        if (*(int *)(lVar1 + 0x1a0) == 0) {
          *(int *)(lVar1 + 0x1b4) = *(int *)(lVar1 + 0x1b4) + 1;
        }
        else if (*(char *)(lVar1 + 99) != '\0') goto LAB_140073a18;
LAB_140073ab7:
        puVar2 = (undefined8 *)FUN_14001d200(lVar1,0x90);
        goto LAB_140073ac1;
      }
      puVar2 = *(undefined8 **)(lVar1 + 0x1c8);
      if (puVar2 == (undefined8 *)0x0) {
        puVar2 = *(undefined8 **)(lVar1 + 0x1c0);
        if (puVar2 == (undefined8 *)0x0) {
          *(int *)(lVar1 + 0x1b8) = *(int *)(lVar1 + 0x1b8) + 1;
          goto LAB_140073ab7;
        }
        *(undefined8 *)(lVar1 + 0x1c0) = *puVar2;
        *(int *)(lVar1 + 0x1b0) = *(int *)(lVar1 + 0x1b0) + 1;
      }
      else {
        *(undefined8 *)(lVar1 + 0x1c8) = *puVar2;
        *(int *)(lVar1 + 0x1b0) = *(int *)(lVar1 + 0x1b0) + 1;
      }
    }
    puVar2[4] = 0;
    puVar2[5] = 0;
    puVar2[0x10] = 0;
    puVar2[0x11] = 0;
    puVar2[0xe] = 0;
    puVar2[0xf] = 0;
    puVar2[0xc] = 0;
    puVar2[0xd] = 0;
    puVar2[10] = 0;
    puVar2[0xb] = 0;
    puVar2[8] = 0;
    puVar2[9] = 0;
    puVar2[6] = 0;
    puVar2[7] = 0;
    puVar2[2] = 0;
    puVar2[3] = 0;
    *puVar2 = 0;
    puVar2[1] = 0;
    iVar4 = 0x59;
    if (param_2 != 0) {
      iVar4 = param_2;
    }
    *(char *)(puVar2 + 4) = (char)iVar4;
    *(char *)((longlong)puVar2 + 0x21) = (char)param_3;
    *(char *)((longlong)puVar2 + 0x22) = (char)param_5;
    if (param_7 == 0) {
      param_7 = (char)(*(char *)(*param_1 + 0x5c) << 6) >> 7 & 0x42;
    }
    *(byte *)((longlong)puVar2 + 0x24) = param_7;
    *(bool *)((longlong)puVar2 + 0x23) = param_2 == 0;
    pcVar3 = FUN_1400c4ab0(param_1,param_6);
    puVar2[6] = pcVar3;
    pcVar3 = FUN_1400c4ab0(param_1,param_4);
    puVar2[5] = pcVar3;
  }
  return puVar2;
}

