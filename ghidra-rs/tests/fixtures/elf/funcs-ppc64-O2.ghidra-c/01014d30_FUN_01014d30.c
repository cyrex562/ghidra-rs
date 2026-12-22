
size_t FUN_01014d30(____const_u8 param_1,ulong param_2,FILE *param_3)

{
  ____u8 dest;
  size_t sVar1;
  int iVar2;
  uchar *puVar3;
  ____const_u8 puVar4;
  ulong uVar5;
  ulong uVar6;
  
  puVar3 = param_3->wend;
  if (puVar3 == (uchar *)0x0) {
    iVar2 = __towrite(param_3);
    if (iVar2 != 0) {
      return 0;
    }
    puVar3 = param_3->wend;
  }
  dest = param_3->wpos;
  if ((ulong)((long)puVar3 - (long)dest) < param_2) {
    sVar1 = (*param_3->write)(param_3,param_1,param_2);
  }
  else {
    uVar5 = 0;
    if ((-1 < param_3->lbf) && (param_2 != 0)) {
      puVar4 = param_1 + param_2;
      uVar5 = param_2;
      uVar6 = param_2;
      do {
        puVar4 = puVar4 + -1;
        if (*puVar4 == 10) {
                    /* Unresolved local var: size_t n@[???] */
          sVar1 = (*param_3->write)(param_3,param_1,uVar5);
          if (sVar1 < uVar5) {
            return sVar1;
          }
          dest = param_3->wpos;
          param_1 = param_1 + uVar5;
          param_2 = param_2 - uVar5;
          goto LAB_01014e38;
        }
        uVar5 = uVar5 - 1;
        uVar6 = uVar6 - 1;
      } while (uVar6 != 0);
      uVar5 = 0;
    }
LAB_01014e38:
    memcpyFast(dest,param_1,param_2);
    param_3->wpos = param_3->wpos + param_2;
    sVar1 = uVar5 + param_2;
  }
  return sVar1;
}

