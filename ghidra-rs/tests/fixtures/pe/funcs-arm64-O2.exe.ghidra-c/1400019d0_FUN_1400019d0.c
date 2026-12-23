
/* WARNING: Removing unreachable block (ram,0x000140001a4c) */
/* WARNING: Removing unreachable block (ram,0x000140001a54) */
/* WARNING: Removing unreachable block (ram,0x000140001a5c) */
/* WARNING: Removing unreachable block (ram,0x000140001a64) */
/* WARNING: Removing unreachable block (ram,0x000140001a70) */
/* WARNING: Removing unreachable block (ram,0x000140001a74) */
/* WARNING: Removing unreachable block (ram,0x000140001a7c) */
/* WARNING: Removing unreachable block (ram,0x000140001b30) */
/* WARNING: Removing unreachable block (ram,0x000140001c64) */
/* WARNING: Removing unreachable block (ram,0x000140001b3c) */
/* WARNING: Removing unreachable block (ram,0x000140001b48) */
/* WARNING: Removing unreachable block (ram,0x000140001b80) */
/* WARNING: Removing unreachable block (ram,0x000140001b94) */
/* WARNING: Removing unreachable block (ram,0x000140001bd4) */
/* WARNING: Removing unreachable block (ram,0x000140001c00) */
/* WARNING: Removing unreachable block (ram,0x000140001c0c) */
/* WARNING: Removing unreachable block (ram,0x000140001bdc) */
/* WARNING: Removing unreachable block (ram,0x000140001be4) */
/* WARNING: Removing unreachable block (ram,0x000140001bb4) */
/* WARNING: Removing unreachable block (ram,0x000140001bec) */
/* WARNING: Removing unreachable block (ram,0x000140001bbc) */
/* WARNING: Removing unreachable block (ram,0x000140001c54) */
/* WARNING: Removing unreachable block (ram,0x000140001bc4) */
/* WARNING: Removing unreachable block (ram,0x000140001bf8) */
/* WARNING: Removing unreachable block (ram,0x000140001c10) */
/* WARNING: Removing unreachable block (ram,0x000140001c24) */
/* WARNING: Removing unreachable block (ram,0x000140001c34) */
/* WARNING: Removing unreachable block (ram,0x000140001c40) */
/* WARNING: Removing unreachable block (ram,0x000140001b60) */
/* WARNING: Removing unreachable block (ram,0x000140001a84) */
/* WARNING: Removing unreachable block (ram,0x000140001a8c) */
/* WARNING: Removing unreachable block (ram,0x000140001a94) */
/* WARNING: Removing unreachable block (ram,0x000140001abc) */
/* WARNING: Removing unreachable block (ram,0x000140001ac8) */
/* WARNING: Removing unreachable block (ram,0x000140001af0) */
/* WARNING: Removing unreachable block (ram,0x000140001af8) */
/* WARNING: Removing unreachable block (ram,0x000140001ae0) */

void FUN_1400019d0(undefined8 param_1,undefined8 param_2,ulonglong param_3,longlong param_4,
                  longlong param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  longlong extraout_x15;
  undefined1 auStack_60 [16];
  
  if ((DAT_14002f0bc & 1) == 0) {
    DAT_14002f0bc = 1;
    FUN_140024128();
    FUN_140004084();
    DAT_140030130 = auStack_60 + extraout_x15 * -0x10;
    DAT_140030124 = 0;
  }
  return;
}

