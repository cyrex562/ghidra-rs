
char * FUN_1400a4220(longlong *param_1,char *param_2,int param_3,undefined4 param_4)

{
  longlong *plVar1;
  char *pcVar2;
  
  if (*param_2 == -0x50) {
    plVar1 = (longlong *)(param_2 + 0x20);
    param_2 = *(char **)(*plVar1 + 8 + (longlong)param_3 * 0x20);
    if (1 < *(byte *)((longlong)param_1 + 0x10c)) {
      *(undefined8 *)(*plVar1 + (longlong)param_3 * 0x20 + 8) = 0;
      return param_2;
    }
    if (param_2 != (char *)0x0) goto LAB_1400a42ed;
  }
  else {
    if (*param_2 != -0x77) {
LAB_1400a42ed:
      pcVar2 = FUN_14007fd20(*param_1,param_2,0,(undefined8 *)0x0);
      return pcVar2;
    }
    pcVar2 = (char *)FUN_14001cfd0(*param_1,0x48);
    if (pcVar2 != (char *)0x0) {
      pcVar2[0] = '\0';
      pcVar2[1] = '\0';
      pcVar2[2] = '\0';
      pcVar2[3] = '\0';
      pcVar2[4] = '\0';
      pcVar2[5] = '\0';
      pcVar2[6] = '\0';
      pcVar2[7] = '\0';
      pcVar2[8] = '\0';
      pcVar2[9] = '\0';
      pcVar2[10] = '\0';
      pcVar2[0xb] = '\0';
      pcVar2[0xc] = '\0';
      pcVar2[0xd] = '\0';
      pcVar2[0xe] = '\0';
      pcVar2[0xf] = '\0';
      pcVar2[0x30] = '\0';
      pcVar2[0x31] = '\0';
      pcVar2[0x32] = '\0';
      pcVar2[0x33] = '\0';
      pcVar2[0x34] = '\0';
      pcVar2[0x35] = '\0';
      pcVar2[0x36] = '\0';
      pcVar2[0x37] = '\0';
      pcVar2[0x38] = '\0';
      pcVar2[0x39] = '\0';
      pcVar2[0x3a] = '\0';
      pcVar2[0x3b] = '\0';
      pcVar2[0x3c] = '\0';
      pcVar2[0x3d] = '\0';
      pcVar2[0x3e] = '\0';
      pcVar2[0x3f] = '\0';
      pcVar2[0x20] = '\0';
      pcVar2[0x21] = '\0';
      pcVar2[0x22] = '\0';
      pcVar2[0x23] = '\0';
      pcVar2[0x24] = '\0';
      pcVar2[0x25] = '\0';
      pcVar2[0x26] = '\0';
      pcVar2[0x27] = '\0';
      pcVar2[0x28] = '\0';
      pcVar2[0x29] = '\0';
      pcVar2[0x2a] = '\0';
      pcVar2[0x2b] = '\0';
      pcVar2[0x2c] = '\0';
      pcVar2[0x2d] = '\0';
      pcVar2[0x2e] = '\0';
      pcVar2[0x2f] = '\0';
      pcVar2[0x10] = '\0';
      pcVar2[0x11] = '\0';
      pcVar2[0x12] = '\0';
      pcVar2[0x13] = '\0';
      pcVar2[0x14] = '\0';
      pcVar2[0x15] = '\0';
      pcVar2[0x16] = '\0';
      pcVar2[0x17] = '\0';
      pcVar2[0x18] = '\0';
      pcVar2[0x19] = '\0';
      pcVar2[0x1a] = '\0';
      pcVar2[0x1b] = '\0';
      pcVar2[0x1c] = '\0';
      pcVar2[0x1d] = '\0';
      pcVar2[0x1e] = '\0';
      pcVar2[0x1f] = '\0';
      pcVar2[0x40] = '\0';
      pcVar2[0x41] = '\0';
      pcVar2[0x42] = '\0';
      pcVar2[0x43] = '\0';
      pcVar2[0x44] = '\0';
      pcVar2[0x45] = '\0';
      pcVar2[0x46] = '\0';
      pcVar2[0x47] = '\0';
      *pcVar2 = -0x4f;
      pcVar2[0x32] = -1;
      pcVar2[0x33] = -1;
      FUN_1400bf660((longlong)pcVar2);
      if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar2 + 0x28)) {
        FUN_1400117e0(param_1);
      }
      *(undefined4 *)(pcVar2 + 0x2c) = param_4;
      *(short *)(pcVar2 + 0x30) = (short)param_3;
      *(char **)(pcVar2 + 0x10) = param_2;
      return pcVar2;
    }
  }
  return (char *)0x0;
}

