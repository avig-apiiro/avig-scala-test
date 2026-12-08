package crypto.blowfish

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.apache.shiro.crypto.cipher.BlowfishCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.cipher.PaddingScheme
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.crypto.engines.BlowfishEngine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder

object BlowfishSamples {
  private val plaintext: Array[Byte] = "blowfish sample payload".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def blowfishWithJca(): Array[Byte] = {
    val keyGenerator = KeyGenerator.getInstance("Blowfish")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("Blowfish/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(8)))
    cipher.doFinal(plaintext)
  }

  def blowfishWithJcaRawKeyAndAlgorithmParameters(): Array[Byte] = {
    val key = new SecretKeySpec(randomBytes(16), "Blowfish")
    val encryptor = Cipher.getInstance("Blowfish/CFB/NoPadding")
    encryptor.init(Cipher.ENCRYPT_MODE, key)
    val ciphertext = encryptor.doFinal(plaintext)

    val parameters = AlgorithmParameters.getInstance("Blowfish")
    parameters.init(encryptor.getParameters.getEncoded)
    val decryptor = Cipher.getInstance("Blowfish/CFB/NoPadding")
    decryptor.init(Cipher.DECRYPT_MODE, key, parameters)
    decryptor.doFinal(ciphertext)
  }

  def blowfishWithJcaBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("Blowfish", BouncyCastleProvider.PROVIDER_NAME)
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("Blowfish/CTR/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(8)))
    cipher.doFinal(plaintext)
  }

  def blowfishCmacWithBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val key = new SecretKeySpec(randomBytes(16), "Blowfish")
    val mac = Mac.getInstance("BlowfishCMAC", BouncyCastleProvider.PROVIDER_NAME)
    mac.init(key)
    mac.doFinal(plaintext)
  }

  def blowfishWithBouncyCastleLightweight(): Array[Byte] = {
    val cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(new BlowfishEngine()), new PKCS7Padding())
    cipher.init(true, new ParametersWithIV(new KeyParameter(randomBytes(16)), randomBytes(8)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val written = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    val total = written + cipher.doFinal(output, written)
    output.take(total)
  }

  def blowfishWithBouncyCastleOpenPgpJca(passphrase: Array[Char]): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptorBuilder = new JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.BLOWFISH)
      .setWithIntegrityPacket(true)
      .setSecureRandom(new SecureRandom())
      .setProvider(BouncyCastleProvider.PROVIDER_NAME)
    val generator = new PGPEncryptedDataGenerator(encryptorBuilder)
    generator.addMethod(new JcePBEKeyEncryptionMethodGenerator(passphrase).setProvider(BouncyCastleProvider.PROVIDER_NAME))
    writeLiteralData(generator)
  }

  def blowfishWithBouncyCastleOpenPgpLightweight(passphrase: Array[Char]): Array[Byte] = {
    val encryptorBuilder = new BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.BLOWFISH)
      .setWithIntegrityPacket(true)
      .setSecureRandom(new SecureRandom())
    val generator = new PGPEncryptedDataGenerator(encryptorBuilder)
    generator.addMethod(new BcPBEKeyEncryptionMethodGenerator(passphrase))
    writeLiteralData(generator)
  }

  private def writeLiteralData(generator: PGPEncryptedDataGenerator): Array[Byte] = {
    val result = new ByteArrayOutputStream()
    val encrypted = generator.open(result, new Array[Byte](4096))
    val literal = new PGPLiteralDataGenerator().open(encrypted, PGPLiteralData.BINARY, "payload", new Date(), new Array[Byte](4096))
    literal.write(plaintext)
    literal.close()
    encrypted.close()
    result.toByteArray
  }

  def blowfishWithApacheShiro(): String = {
    val cipherService = new BlowfishCipherService()
    cipherService.setKeySize(128)
    cipherService.setMode(OperationMode.CBC)
    cipherService.setPaddingScheme(PaddingScheme.PKCS5)
    val key = cipherService.generateNewKey(128)
    cipherService.encrypt(plaintext, key.getEncoded).toBase64
  }
}
