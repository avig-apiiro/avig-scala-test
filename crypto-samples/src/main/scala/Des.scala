package crypto.des

import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.DESKeySpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.apache.commons.codec.digest.UnixCrypt
import org.apache.shiro.crypto.cipher.DefaultBlockCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.cipher.PaddingScheme
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.crypto.engines.DESEngine
import org.bouncycastle.crypto.generators.DESKeyGenerator
import org.bouncycastle.crypto.macs.CBCBlockCipherMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.DESParameters
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor
import org.jasypt.util.text.BasicTextEncryptor

object DesSamples {
  private val plaintext: Array[Byte] = "sample plaintext".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def desWithJcaKeyGenerator(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("DES")
    keyGenerator.init(56)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    val parameters = AlgorithmParameters.getInstance("DES")
    parameters.init(new IvParameterSpec(cipher.getIV))
    cipher.doFinal(plaintext)
  }

  def desWithJcaSecretKeyFactory(): Unit = {
    val keySpec = new DESKeySpec(randomBytes(8))
    val key = SecretKeyFactory.getInstance("DES").generateSecret(keySpec)
    val cipher = Cipher.getInstance("DES/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def desWithJcaSecretKeySpec(): Unit = {
    val key = new SecretKeySpec(randomBytes(8), "DES")
    val cipher = Cipher.getInstance("DES")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def desWithJcaPasswordBasedEncryption(): Unit = {
    val keySpec = new PBEKeySpec("sample-password".toCharArray)
    val key = SecretKeyFactory.getInstance("PBEWithMD5AndDES").generateSecret(keySpec)
    val cipher = Cipher.getInstance("PBEWithMD5AndDES")
    cipher.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(randomBytes(8), 1000))
    cipher.doFinal(plaintext)
  }

  def desWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("DES", "BC")
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DES/CTR/NoPadding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
    val mac = Mac.getInstance("DESMAC", "BC")
    mac.init(key)
    mac.doFinal(plaintext)
  }

  def desWithBouncyCastleLightweight(): Unit = {
    val keyGenerator = new DESKeyGenerator()
    keyGenerator.init(new KeyGenerationParameters(new SecureRandom(), 64))
    val key = keyGenerator.generateKey()
    val cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(new DESEngine()), new PKCS7Padding())
    cipher.init(true, new ParametersWithIV(new DESParameters(key), randomBytes(8)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def desCbcMacWithBouncyCastleLightweight(): Unit = {
    val key = randomBytes(8)
    DESParameters.setOddParity(key)
    val mac = new CBCBlockCipherMac(new DESEngine())
    mac.init(new DESParameters(key))
    mac.update(plaintext, 0, plaintext.length)
    val output = new Array[Byte](mac.getMacSize)
    mac.doFinal(output, 0)
  }

  def desWithJasyptStandardPbeEncryptor(): Unit = {
    val encryptor = new StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithMD5AndDES")
    encryptor.setPassword("sample-password")
    encryptor.encrypt("sample plaintext")
  }

  def desWithJasyptBasicTextEncryptor(): Unit = {
    val encryptor = new BasicTextEncryptor()
    encryptor.setPassword("sample-password")
    encryptor.encrypt("sample plaintext")
  }

  def desWithApacheCommonsCodecUnixCrypt(): Unit = {
    UnixCrypt.crypt("sample-password", "ab")
  }

  def desWithApacheShiro(): Unit = {
    val cipherService = new DefaultBlockCipherService("DES")
    cipherService.setMode(OperationMode.CBC)
    cipherService.setPaddingScheme(PaddingScheme.PKCS5)
    cipherService.setKeySize(64)
    cipherService.setInitializationVectorSize(64)
    val key = cipherService.generateNewKey().getEncoded
    cipherService.encrypt(plaintext, key)
  }
}
