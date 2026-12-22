
void parserDoubleLinkSelect_part_0(long *param_1,char *param_2)

{
  char cVar1;
  char *pcVar2;
  char *pcVar3;
  char *pcVar4;
  int iVar5;
  
  iVar5 = 1;
  pcVar3 = param_2;
  pcVar4 = (char *)0x0;
  do {
    pcVar2 = pcVar3;
    *(char **)(pcVar2 + 0x58) = pcVar4;
    *(uint *)(pcVar2 + 4) = *(uint *)(pcVar2 + 4) | 0x100;
    pcVar3 = *(char **)(pcVar2 + 0x50);
    if (pcVar3 == (char *)0x0) goto LAB_00435b54;
    iVar5 = iVar5 + 1;
    if (*(long *)(pcVar3 + 0x48) != 0) {
      cVar1 = *pcVar2;
      if (cVar1 == -0x79) {
        pcVar3 = "EXCEPT";
      }
      else {
        pcVar3 = "INTERSECT";
        if ((cVar1 != -0x78) && (pcVar3 = "UNION", cVar1 == -0x7a)) {
          pcVar3 = "UNION ALL";
        }
      }
      pcVar4 = "ORDER BY";
      goto LAB_00435bb1;
    }
    pcVar4 = pcVar2;
  } while (*(long *)(pcVar3 + 0x60) == 0);
  cVar1 = *pcVar2;
  if (cVar1 == -0x79) {
    pcVar3 = "EXCEPT";
  }
  else {
    pcVar3 = "INTERSECT";
    if ((cVar1 != -0x78) && (pcVar3 = "UNION ALL", cVar1 != -0x7a)) {
      pcVar3 = "UNION";
    }
  }
  pcVar4 = "LIMIT";
LAB_00435bb1:
  sqlite3ErrorMsg(param_1,"%s clause should come after %s not before",pcVar4,pcVar3);
LAB_00435b54:
  if ((((param_2[5] & 4U) == 0) && (0 < *(int *)(*param_1 + 0x98))) &&
     (*(int *)(*param_1 + 0x98) < iVar5)) {
    sqlite3ErrorMsg(param_1,"too many terms in compound SELECT");
    return;
  }
  return;
}

