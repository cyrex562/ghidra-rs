
void updateRangeAffinityStr(char *param_1,int param_2,long param_3)

{
  byte bVar1;
  char cVar2;
  char cVar3;
  byte bVar4;
  byte bVar5;
  int iVar6;
  long lVar7;
  char *pcVar8;
  
  if (param_2 == 0) {
    return;
  }
  lVar7 = 0;
  do {
    cVar2 = *param_1;
    cVar3 = cVar2;
    if (cVar2 == -0x51) {
      cVar3 = param_1[2];
    }
    pcVar8 = param_1;
    if (cVar3 == -0x50) {
      if (1 < **(int **)(param_1 + 0x20)) goto LAB_0040e463;
    }
    else if ((cVar3 == -0x77) && (1 < **(int **)(*(long *)(param_1 + 0x20) + 0x20))) {
LAB_0040e463:
      if ((param_1[2] == -0x77) || (cVar2 == -0x77)) {
        pcVar8 = *(char **)(*(long *)(*(long *)(param_1 + 0x20) + 0x20) + (long)(int)lVar7 * 0x18 +
                           8);
      }
      else {
        pcVar8 = *(char **)(*(long *)(param_1 + 0x20) + 8 + (long)(int)lVar7 * 0x18);
      }
    }
    bVar1 = *(byte *)(param_3 + lVar7);
    bVar5 = sqlite3ExprAffinity(pcVar8);
    if (((char)bVar5 < 'A') || ((char)bVar1 < 'A')) {
      bVar4 = bVar1 | 0x40;
      if ('@' < (char)bVar5) {
        bVar4 = bVar5;
      }
      if (bVar4 != 0x41) goto LAB_0040e498;
LAB_0040e41e:
      *(undefined1 *)(param_3 + lVar7) = 0x41;
    }
    else {
      if (((char)bVar5 < 'C') && ((char)bVar1 < 'C')) goto LAB_0040e41e;
LAB_0040e498:
      iVar6 = sqlite3ExprNeedsNoAffinityChange(pcVar8,(int)(char)bVar1);
      if (iVar6 != 0) goto LAB_0040e41e;
    }
    lVar7 = lVar7 + 1;
    if (param_2 == lVar7) {
      return;
    }
  } while( true );
}

