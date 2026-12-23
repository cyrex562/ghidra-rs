
void parserDoubleLinkSelect(long *param_1,char *param_2)

{
  int iVar1;
  char *pcVar2;
  char *pcVar3;
  char *pcVar4;
  char *pcVar5;
  int iVar6;
  
  if (*(long *)(param_2 + 0x50) != 0) {
    pcVar2 = "ORDER BY";
    pcVar3 = (char *)0x0;
    pcVar5 = param_2;
    iVar1 = 1;
    do {
      iVar6 = iVar1;
      pcVar4 = pcVar5;
      pcVar5 = *(char **)(pcVar4 + 0x50);
      *(char **)(pcVar4 + 0x58) = pcVar3;
      *(uint *)(pcVar4 + 4) = *(uint *)(pcVar4 + 4) | 0x100;
      if (pcVar5 == (char *)0x0) goto LAB_0108ea04;
      if (*(long *)(pcVar5 + 0x48) != 0) goto LAB_0108e9bc;
      pcVar3 = pcVar4;
      iVar1 = iVar6 + 1;
    } while (*(long *)(pcVar5 + 0x60) == 0);
    pcVar2 = "LIMIT";
LAB_0108e9bc:
    iVar6 = iVar6 + 1;
    if ((byte)(*pcVar4 + 0x7aU) < 3) {
      pcVar3 = (&PTR_s_UNION_ALL_01108000)[(byte)(*pcVar4 + 0x7a)];
    }
    else {
      pcVar3 = "UNION";
    }
    sqlite3ErrorMsg(param_1,"%s clause should come after %s not before",pcVar2,pcVar3);
LAB_0108ea04:
    if (((byte)param_2[5] >> 2 & 1) == 0) {
      if ((0 < *(int *)(*param_1 + 0x98)) && (*(int *)(*param_1 + 0x98) < iVar6)) {
        sqlite3ErrorMsg(param_1,"too many terms in compound SELECT");
        return;
      }
    }
  }
  return;
}

