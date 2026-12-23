
void exprCommute(undefined8 param_1,byte *param_2)

{
  long lVar1;
  long lVar2;
  char *pcVar3;
  long lVar4;
  char *pcVar5;
  undefined1 auVar6 [16];
  
  pcVar5 = *(char **)(param_2 + 0x10);
  if ((*pcVar5 != -0x50) && (pcVar3 = *(char **)(param_2 + 0x18), *pcVar3 != -0x50)) {
    if ((pcVar5[5] & 1U) == 0) {
      if (((pcVar3[5] & 1U) != 0) || (lVar1 = sqlite3ExprCollSeq(param_1,pcVar5), lVar1 == 0))
      goto LAB_010ca3e0;
    }
    else {
      pcVar3 = pcVar5;
LAB_010ca3e0:
      lVar1 = sqlite3ExprCollSeq(param_1,pcVar3);
    }
    lVar4 = *(long *)(param_2 + 0x18);
    if (((*(byte *)(lVar4 + 5) & 1) != 0) ||
       (((lVar4 = *(long *)(param_2 + 0x10), lVar4 != 0 && ((*(byte *)(lVar4 + 5) & 1) != 0)) ||
        (lVar2 = sqlite3ExprCollSeq(param_1), lVar2 == 0)))) {
      lVar2 = sqlite3ExprCollSeq(param_1,lVar4);
    }
    if (lVar1 == lVar2) goto LAB_010ca434;
  }
  *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) ^ 0x200;
LAB_010ca434:
  auVar6 = NEON_ext(*(undefined1 (*) [16])(param_2 + 0x10),*(undefined1 (*) [16])(param_2 + 0x10),8,
                    1);
  *(long *)(param_2 + 0x18) = auVar6._8_8_;
  *(long *)(param_2 + 0x10) = auVar6._0_8_;
  if (0x35 < *param_2) {
    *param_2 = (*param_2 - 0x36 ^ 2) + 0x36;
  }
  return;
}

