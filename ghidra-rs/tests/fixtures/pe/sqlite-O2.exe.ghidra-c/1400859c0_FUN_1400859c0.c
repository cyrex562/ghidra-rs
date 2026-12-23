
void FUN_1400859c0(longlong *param_1,longlong *param_2,longlong *param_3,longlong param_4)

{
  byte bVar1;
  byte bVar2;
  char cVar3;
  char *pcVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  longlong lVar7;
  undefined **ppuVar8;
  uint local_34;
  
  if ((*param_3 != 0) && ((char)param_3[4] == '\0')) {
joined_r0x000140085a38:
    if (param_2 == (longlong *)0x0) {
      FUN_1400117e0(param_1);
      return;
    }
    lVar7 = 0;
    do {
      bVar1 = *(byte *)(*param_2 + lVar7);
      bVar2 = *(byte *)(*param_3 + lVar7);
      if (bVar1 == bVar2) {
        if ((ulonglong)bVar1 == 0) {
          pcVar4 = (char *)0x0;
          puVar6 = FUN_14007f0d0(*param_1,(int *)param_2[2],0);
          param_3[2] = (longlong)puVar6;
          puVar6 = FUN_14007f0d0(*param_1,(int *)param_2[3],0);
          param_3[3] = (longlong)puVar6;
          if ((char *)param_2[5] != (char *)0x0) {
            pcVar4 = FUN_14007fd20(*param_1,(char *)param_2[5],0,(undefined8 *)0x0);
          }
          param_3[5] = (longlong)pcVar4;
          if ((char *)param_2[6] == (char *)0x0) {
            pcVar4 = (char *)0x0;
          }
          else {
            pcVar4 = FUN_14007fd20(*param_1,(char *)param_2[6],0,(undefined8 *)0x0);
          }
          param_3[6] = (longlong)pcVar4;
          *(undefined1 *)((longlong)param_3 + 0x21) = *(undefined1 *)((longlong)param_2 + 0x21);
          *(undefined1 *)((longlong)param_3 + 0x22) = *(undefined1 *)((longlong)param_2 + 0x22);
          cVar3 = (char)param_2[4];
          *(char *)(param_3 + 4) = cVar3;
          *(undefined1 *)((longlong)param_3 + 0x24) = *(undefined1 *)((longlong)param_2 + 0x24);
          goto joined_r0x000140085b1a;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) goto LAB_140085a75;
      lVar7 = lVar7 + 1;
    } while( true );
  }
  FUN_140073770(param_1,(longlong)param_3,param_2);
  cVar3 = (char)param_3[4];
joined_r0x000140085b1a:
  if (((cVar3 != 'Y') || ((param_3[5] == 0 && (param_3[6] == 0)))) ||
     (((int *)param_3[3] != (int *)0x0 && (*(int *)param_3[3] == 1)))) {
    if ((*(byte *)(param_4 + 6) & 1) == 0) goto LAB_140085b3c;
    if (param_3[9] == 0) {
      lVar7 = *param_1;
      pcVar4 = *(char **)(param_4 + 0x38);
      if (pcVar4 == "row_number") {
        ppuVar8 = &PTR_s_row_number_140104d20;
      }
      else if (pcVar4 == "dense_rank") {
        ppuVar8 = &PTR_s_dense_rank_140104d38;
      }
      else if (pcVar4 == "rank") {
        ppuVar8 = &PTR_DAT_140104d50;
      }
      else if (pcVar4 == "percent_rank") {
        ppuVar8 = &PTR_s_percent_rank_140104d68;
      }
      else if (pcVar4 == "cume_dist") {
        ppuVar8 = &PTR_s_cume_dist_140104d80;
      }
      else if (pcVar4 == "ntile") {
        ppuVar8 = &PTR_s_ntile_140104d98;
      }
      else if (pcVar4 == "lead") {
        ppuVar8 = &PTR_DAT_140104db0;
      }
      else {
        if (pcVar4 != "lag") goto LAB_140085b3c;
        ppuVar8 = &PTR_DAT_140104dc8;
      }
      if ((char *)param_3[5] != (char *)0x0) {
        FUN_14004fd70(lVar7,(char *)param_3[5]);
      }
      if ((char *)param_3[6] != (char *)0x0) {
        FUN_14004fd70(lVar7,(char *)param_3[6]);
      }
      param_3[5] = 0;
      param_3[6] = 0;
      *(undefined1 *)(param_3 + 4) = *(undefined1 *)(ppuVar8 + 1);
      cVar3 = *(char *)((longlong)ppuVar8 + 0xc);
      *(char *)((longlong)param_3 + 0x21) = cVar3;
      *(undefined1 *)((longlong)param_3 + 0x22) = *(undefined1 *)(ppuVar8 + 2);
      *(undefined1 *)((longlong)param_3 + 0x24) = 0;
      if (cVar3 == 'V') {
        local_34 = 0;
        uVar5 = FUN_14004f7b0(&DAT_1400ff6a3,&local_34);
        puVar6 = FUN_14001cfd0(lVar7,(ulonglong)((int)uVar5 == 0) * 2 + 0x48);
        if (puVar6 != (undefined8 *)0x0) {
          *puVar6 = 0;
          puVar6[1] = 0;
          puVar6[6] = 0;
          puVar6[7] = 0;
          puVar6[4] = 0;
          puVar6[5] = 0;
          puVar6[2] = 0;
          puVar6[3] = 0;
          puVar6[8] = 0;
          *(undefined1 *)puVar6 = 0x9a;
          *(undefined2 *)((longlong)puVar6 + 0x32) = 0xffff;
          if ((int)uVar5 == 0) {
            puVar6[1] = puVar6 + 9;
            *(undefined2 *)(puVar6 + 9) = 0x31;
          }
          else {
            *(uint *)((longlong)puVar6 + 4) = (uint)(local_34 == 0) * 0x10000000 + 0x10800400;
            *(uint *)(puVar6 + 1) = local_34;
          }
          *(undefined4 *)(puVar6 + 5) = 1;
        }
        param_3[5] = (longlong)puVar6;
      }
      goto LAB_140085b3c;
    }
  }
  FUN_1400117e0(param_1);
LAB_140085b3c:
  param_3[10] = param_4;
  return;
LAB_140085a75:
  param_2 = (longlong *)param_2[8];
  goto joined_r0x000140085a38;
}

