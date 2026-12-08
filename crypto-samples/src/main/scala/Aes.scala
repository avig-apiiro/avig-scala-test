package crypto.aes

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import com.azure.identity.DefaultAzureCredentialBuilder
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder
import com.azure.security.keyvault.keys.cryptography.models.EncryptionAlgorithm
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.AEAD
import com.google.cloud.kms.v1.CryptoKey
import com.google.cloud.kms.v1.CryptoKey.CryptoKeyPurpose
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.KeyRingName
import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.AesGcmKeyManager
import com.google.crypto.tink.aead.AesGcmParameters
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.google.crypto.tink.subtle.AesGcmJce
import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.AESEncrypter
import com.softwaremill.session.Crypto
import io.github.honeycombcheesecake.play.silhouette.crypto.JcaCrypter
import io.github.honeycombcheesecake.play.silhouette.crypto.JcaCrypterSettings
import org.apache.shiro.crypto.cipher.AesCipherService
import org.apache.shiro.crypto.cipher.DefaultBlockCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.cipher.PaddingScheme
import org.bouncycastle.crypto.CipherKeyGenerator
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.AESWrapPadEngine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor
import org.jasypt.iv.RandomIvGenerator
import org.jasypt.util.text.AES256TextEncryptor
import org.springframework.security.crypto.encrypt.AesBytesEncryptor
import org.springframework.security.crypto.encrypt.Encryptors
import org.springframework.security.crypto.keygen.KeyGenerators
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.DataKeySpec
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest
import tsec.cipher.symmetric.AADEncryptor
import tsec.cipher.symmetric.CipherText
import tsec.cipher.symmetric.IvGen
import tsec.cipher.symmetric.PlainText
import tsec.cipher.symmetric.jca.AES256GCM
import tsec.cipher.symmetric.jca.SecretKey

import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.spec
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

object AesSamples {
  private val plaintext: Array[Byte] = "sample plaintext".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(size: Int): Array[Byte] = {
    val bytes = new Array[Byte](size)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def aesGcmWithJca(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("AES")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, randomBytes(12)))
    cipher.updateAAD("header".getBytes(StandardCharsets.UTF_8))
    cipher.doFinal(plaintext)
  }

  def aesCbcWithJcaSecretKeySpec(): Unit = {
    val key = new SecretKeySpec(randomBytes(16), "AES")
    val parameters = AlgorithmParameters.getInstance("AES")
    parameters.init(new IvParameterSpec(randomBytes(16)))
    val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, parameters)
    cipher.doFinal(plaintext)
  }

  def aesWithJcaPasswordDerivedKey(): Unit = {
    val keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    val derived = keyFactory.generateSecret(new PBEKeySpec("sample-password".toCharArray, randomBytes(16), 210000, 256))
    val key = new SecretKeySpec(derived.getEncoded, "AES")
    val cipher = Cipher.getInstance("AES/CTR/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(16)))
    cipher.doFinal(plaintext)
  }

  def aesKeyWrapWithJca(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("AES")
    keyGenerator.init(256)
    val keyEncryptionKey = keyGenerator.generateKey()
    val dataKey = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("AESWrap")
    cipher.init(Cipher.WRAP_MODE, keyEncryptionKey)
    cipher.wrap(dataKey)
  }

  def aesWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("AES", "BC")
    keyGenerator.init(192)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyGenerator.generateKey(), new GCMParameterSpec(128, randomBytes(12)))
    cipher.doFinal(plaintext)
  }

  def aesGcmWithBouncyCastleLightweight(): Unit = {
    val keyGenerator = new CipherKeyGenerator()
    keyGenerator.init(new KeyGenerationParameters(new SecureRandom(), 256))
    val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
    cipher.init(true, new AEADParameters(new KeyParameter(keyGenerator.generateKey()), 128, randomBytes(12)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def aesCbcWithBouncyCastleLightweight(): Unit = {
    val cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()), new PKCS7Padding())
    cipher.init(true, new ParametersWithIV(new KeyParameter(randomBytes(32)), randomBytes(16)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def aesKeyWrapWithBouncyCastleLightweight(): Unit = {
    val wrapEngine = new AESWrapPadEngine()
    wrapEngine.init(true, new KeyParameter(randomBytes(32)))
    val dataKey = randomBytes(32)
    wrapEngine.wrap(dataKey, 0, dataKey.length)
  }

  def aesWithTinkKeyTemplate(): Unit = {
    AeadConfig.register()
    val keysetHandle = KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM"))
    val aead = keysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[Aead])
    aead.encrypt(plaintext, "context".getBytes(StandardCharsets.UTF_8))
  }

  def aesWithTinkParameters(): Unit = {
    AeadConfig.register()
    val parameters = AesGcmParameters.builder()
      .setKeySizeBytes(32)
      .setIvSizeBytes(12)
      .setTagSizeBytes(16)
      .setVariant(AesGcmParameters.Variant.TINK)
      .build()
    val predefinedHandle = KeysetHandle.generateNew(PredefinedAeadParameters.AES128_GCM)
    val templateHandle = KeysetHandle.generateNew(AesGcmKeyManager.aes256GcmTemplate())
    val keysetHandle = KeysetHandle.generateNew(parameters)
    require(predefinedHandle.size() == 1 && templateHandle.size() == 1)
    keysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[Aead]).encrypt(plaintext, Array.emptyByteArray)
  }

  def aesWithTinkSubtle(): Unit = {
    val aead = new AesGcmJce(randomBytes(32))
    aead.encrypt(plaintext, "context".getBytes(StandardCharsets.UTF_8))
  }

  def aesWithSpringSecurityEncryptors(): Unit = {
    val salt = KeyGenerators.string().generateKey()
    val stronger = Encryptors.stronger("sample-password", salt)
    val standard = Encryptors.standard("sample-password", salt)
    val explicit = new AesBytesEncryptor("sample-password", salt, KeyGenerators.secureRandom(12), AesBytesEncryptor.CipherAlgorithm.GCM)
    stronger.encrypt(plaintext)
    standard.encrypt(plaintext)
    explicit.encrypt(plaintext)
  }

  def aesWithJasyptPbeEncryptor(): Unit = {
    val encryptor = new StandardPBEStringEncryptor()
    encryptor.setPassword("sample-password")
    encryptor.setAlgorithm("PBEWithHMACSHA512AndAES_256")
    encryptor.setIvGenerator(new RandomIvGenerator())
    encryptor.encrypt("sample plaintext")
  }

  def aesWithJasyptTextEncryptor(): Unit = {
    val encryptor = new AES256TextEncryptor()
    encryptor.setPassword("sample-password")
    encryptor.encrypt("sample plaintext")
  }

  def aesWithApacheShiroAesCipherService(): Unit = {
    val cipherService = new AesCipherService()
    cipherService.setKeySize(256)
    cipherService.setMode(OperationMode.GCM)
    cipherService.setPaddingScheme(PaddingScheme.NONE)
    val key = cipherService.generateNewKey()
    cipherService.encrypt(plaintext, key.getEncoded)
  }

  def aesWithApacheShiroBlockCipherService(): Unit = {
    val cipherService = new DefaultBlockCipherService("AES")
    cipherService.setKeySize(128)
    cipherService.setMode(OperationMode.CBC)
    cipherService.setPaddingScheme(PaddingScheme.PKCS5)
    val key = cipherService.generateNewKey(128)
    cipherService.encrypt(plaintext, key.getEncoded)
  }

  def aesWithLazysodium(): Unit = {
    val lazySodium = new LazySodiumJava(new SodiumJava())
    val key = lazySodium.keygen(AEAD.Method.AES256GCM)
    val nonce = lazySodium.nonce(AEAD.AES256GCM_NPUBBYTES)
    lazySodium.encrypt("sample plaintext", null, nonce, key, AEAD.Method.AES256GCM)
  }

  def aesWithTsec(): Unit = {
    implicit val ivStrategy: IvGen[IO, AES256GCM] = AES256GCM.defaultIvStrategy[IO]
    implicit val encryptor: AADEncryptor[IO, AES256GCM, SecretKey] = AES256GCM.genEncryptor[IO]
    val program: IO[CipherText[AES256GCM]] = for {
      key <- AES256GCM.generateKey[IO]
      encrypted <- AES256GCM.encrypt[IO](PlainText(plaintext), key)
    } yield encrypted
    program.unsafeRunSync()
  }

  def aesWithPlaySilhouetteCrypter(): Unit = {
    val crypter = new JcaCrypter(JcaCrypterSettings("sample-crypter-key"))
    crypter.encrypt("sample plaintext")
  }

  def aesWithAkkaHttpSessionCrypto(): Unit = {
    val encrypted = Crypto.encrypt_AES("sample plaintext", "sample-server-secret-of-at-least-64-characters-0123456789abcdefghij")
    Crypto.decrypt_AES(encrypted, "sample-server-secret-of-at-least-64-characters-0123456789abcdefghij")
  }

  def aesWithNimbusJoseJwe(): Unit = {
    val header = new JWEHeader(JWEAlgorithm.A256KW, EncryptionMethod.A256GCM)
    val jweObject = new JWEObject(header, new Payload("sample plaintext"))
    jweObject.encrypt(new AESEncrypter(randomBytes(32)))
    jweObject.serialize()
  }

  def aesDataKeyWithAwsKms(): Unit = {
    val kmsClient = KmsClient.create()
    val request = GenerateDataKeyRequest.builder()
      .keyId("alias/sample-key")
      .keySpec(DataKeySpec.AES_256)
      .build()
    kmsClient.generateDataKey(request)
  }

  def aesWithGcpKms(): Unit = {
    val kmsClient = KeyManagementServiceClient.create()
    val cryptoKey = CryptoKey.newBuilder()
      .setPurpose(CryptoKeyPurpose.RAW_ENCRYPT_DECRYPT)
      .setVersionTemplate(CryptoKeyVersionTemplate.newBuilder().setAlgorithm(CryptoKeyVersionAlgorithm.AES_256_GCM))
      .build()
    kmsClient.createCryptoKey(KeyRingName.of("sample-project", "global", "sample-ring"), "sample-key", cryptoKey)
  }

  def aesWithAzureKeyVault(): Unit = {
    val cryptographyClient = new CryptographyClientBuilder()
      .keyIdentifier("https://sample.managedhsm.azure.net/keys/sample-key")
      .credential(new DefaultAzureCredentialBuilder().build())
      .buildClient()
    cryptographyClient.encrypt(EncryptionAlgorithm.A256GCM, plaintext)
  }

  def aesWithJcaPackageQualifiedSpecs(): Unit = {
    val keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    val derived = keyFactory.generateSecret(new spec.PBEKeySpec("sample-password".toCharArray, randomBytes(16), 210000, 256))
    val key = new spec.SecretKeySpec(derived.getEncoded, "AES")
    val cipher = Cipher.getInstance("AES/CTR/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new spec.IvParameterSpec(randomBytes(16)))
    cipher.doFinal(plaintext)
  }

  def aesWithLazysodiumNative(): Unit = {
    val sodium = new LazySodiumJava(new SodiumJava())
    val key = new Array[Byte](32)
    sodium.cryptoAeadAES256GCMKeygen(key)
    println(key.length)
  }
}
