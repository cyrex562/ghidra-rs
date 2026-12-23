
float FUN_004011e4(float param_1,undefined4 param_2)

{
  uint in_fpscr;
  float fVar1;
  
  fVar1 = (float)VectorSignedToFloat(param_2,(byte)(in_fpscr >> 0x16) & 3);
  return param_1 * fVar1 + 0.5;
}

