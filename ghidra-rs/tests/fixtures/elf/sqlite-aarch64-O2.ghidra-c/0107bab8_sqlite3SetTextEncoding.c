
void sqlite3SetTextEncoding(long param_1,byte param_2)

{
  uint *puVar1;
  long lVar2;
  byte bVar3;
  uint uVar4;
  undefined1 *puVar5;
  uint uVar6;
  byte *pbVar7;
  char *pcVar8;
  
  puVar1 = (uint *)(param_1 + 0x260);
  *(byte *)(param_1 + 0x60) = param_2;
  if (*(long *)(param_1 + 0x270) == 0) {
    uVar6 = *(uint *)(param_1 + 0x264);
  }
  else {
    uVar6 = *puVar1;
    uVar4 = 0;
    if (uVar6 != 0) {
      uVar4 = 0x2eb35835 / uVar6;
    }
    puVar1 = (uint *)(*(long *)(param_1 + 0x270) + (ulong)(0x2eb35835 - uVar4 * uVar6) * 0x10);
    uVar6 = *puVar1;
  }
  if (uVar6 != 0) {
    puVar5 = (undefined1 *)(puVar1 + 2);
LAB_0107bb08:
    puVar5 = *(undefined1 **)puVar5;
    uVar6 = uVar6 - 1;
    pcVar8 = "BINARY";
    pbVar7 = *(byte **)((long)puVar5 + 0x18);
    do {
      bVar3 = *pbVar7;
      if (bVar3 == *pcVar8) {
        if (bVar3 == 0) goto LAB_0107bb6c;
      }
      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[(byte)*pcVar8]) goto LAB_0107bb4c;
      pbVar7 = pbVar7 + 1;
      pcVar8 = pcVar8 + 1;
    } while( true );
  }
  puVar5 = findElementWithHash_nullElement;
LAB_0107bb6c:
  lVar2 = 0;
  if (*(long *)((long)puVar5 + 0x10) != 0) {
    lVar2 = *(long *)((long)puVar5 + 0x10) + (ulong)param_2 * 0x28 + -0x28;
  }
  *(long *)(param_1 + 0x10) = lVar2;
  return;
LAB_0107bb4c:
  if (uVar6 == 0) goto code_r0x0107bb50;
  goto LAB_0107bb08;
code_r0x0107bb50:
  puVar5 = findElementWithHash_nullElement;
  goto LAB_0107bb6c;
}

