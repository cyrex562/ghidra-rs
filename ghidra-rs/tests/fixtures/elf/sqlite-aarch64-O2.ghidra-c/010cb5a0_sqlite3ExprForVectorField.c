
char * sqlite3ExprForVectorField(long *param_1,char *param_2,int param_3,undefined4 param_4)

{
  char *pcVar1;
  undefined8 *puVar2;
  
  if (*param_2 == -0x50) {
    puVar2 = (undefined8 *)(*(long *)(param_2 + 0x20) + (long)param_3 * 0x18 + 8);
    param_2 = (char *)*puVar2;
    pcVar1 = param_2;
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      if (param_2 != (char *)0x0) goto LAB_010cb670;
    }
    else {
      *puVar2 = 0;
    }
  }
  else {
    if (*param_2 != -0x77) {
LAB_010cb670:
      pcVar1 = (char *)exprDup(*param_1,param_2,0,0);
      return pcVar1;
    }
    pcVar1 = (char *)sqlite3DbMallocRawNN(*param_1,0x48);
    if (pcVar1 != (char *)0x0) {
      pcVar1[0x40] = '\0';
      pcVar1[0x41] = '\0';
      pcVar1[0x42] = '\0';
      pcVar1[0x43] = '\0';
      pcVar1[0x44] = '\0';
      pcVar1[0x45] = '\0';
      pcVar1[0x46] = '\0';
      pcVar1[0x47] = '\0';
      pcVar1[8] = '\0';
      pcVar1[9] = '\0';
      pcVar1[10] = '\0';
      pcVar1[0xb] = '\0';
      pcVar1[0xc] = '\0';
      pcVar1[0xd] = '\0';
      pcVar1[0xe] = '\0';
      pcVar1[0xf] = '\0';
      pcVar1[0] = '\0';
      pcVar1[1] = '\0';
      pcVar1[2] = '\0';
      pcVar1[3] = '\0';
      pcVar1[4] = '\0';
      pcVar1[5] = '\0';
      pcVar1[6] = '\0';
      pcVar1[7] = '\0';
      pcVar1[0x18] = '\0';
      pcVar1[0x19] = '\0';
      pcVar1[0x1a] = '\0';
      pcVar1[0x1b] = '\0';
      pcVar1[0x1c] = '\0';
      pcVar1[0x1d] = '\0';
      pcVar1[0x1e] = '\0';
      pcVar1[0x1f] = '\0';
      pcVar1[0x10] = '\0';
      pcVar1[0x11] = '\0';
      pcVar1[0x12] = '\0';
      pcVar1[0x13] = '\0';
      pcVar1[0x14] = '\0';
      pcVar1[0x15] = '\0';
      pcVar1[0x16] = '\0';
      pcVar1[0x17] = '\0';
      *pcVar1 = -0x4f;
      pcVar1[0x28] = '\0';
      pcVar1[0x29] = '\0';
      pcVar1[0x2a] = '\0';
      pcVar1[0x2b] = '\0';
      pcVar1[0x2c] = '\0';
      pcVar1[0x2d] = '\0';
      pcVar1[0x2e] = '\0';
      pcVar1[0x2f] = '\0';
      pcVar1[0x20] = '\0';
      pcVar1[0x21] = '\0';
      pcVar1[0x22] = '\0';
      pcVar1[0x23] = '\0';
      pcVar1[0x24] = '\0';
      pcVar1[0x25] = '\0';
      pcVar1[0x26] = '\0';
      pcVar1[0x27] = '\0';
      pcVar1[0x38] = '\0';
      pcVar1[0x39] = '\0';
      pcVar1[0x3a] = '\0';
      pcVar1[0x3b] = '\0';
      pcVar1[0x3c] = '\0';
      pcVar1[0x3d] = '\0';
      pcVar1[0x3e] = '\0';
      pcVar1[0x3f] = '\0';
      pcVar1[0x30] = '\0';
      pcVar1[0x31] = '\0';
      pcVar1[0x32] = '\0';
      pcVar1[0x33] = '\0';
      pcVar1[0x34] = '\0';
      pcVar1[0x35] = '\0';
      pcVar1[0x36] = '\0';
      pcVar1[0x37] = '\0';
      pcVar1[0x32] = -1;
      pcVar1[0x33] = -1;
      exprSetHeight(pcVar1);
      if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar1 + 0x28)) {
        sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      }
      *(undefined4 *)(pcVar1 + 0x2c) = param_4;
      *(short *)(pcVar1 + 0x30) = (short)param_3;
      *(char **)(pcVar1 + 0x10) = param_2;
    }
  }
  return pcVar1;
}

